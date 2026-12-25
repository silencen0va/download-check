package app.downloadcheck;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ServiceInfo;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.os.FileObserver;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.IBinder;
import android.os.SystemClock;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

public final class DownloadService extends Service {
    private static final String STOP = "app.downloadcheck.STOP";
    private static final String MONITOR_CHANNEL = "monitor";
    private static final String RESULTS_CHANNEL = "results";
    private static final String ALERTS_CHANNEL = "detections";
    private static final long RECONCILE_MS = 30_000;
    private static final long SETTLE_MS = 5_000;
    private static final long WRITE_EVENT_TIMEOUT_MS = 2 * 60_000;
    private static final long SOURCE_GRACE_MS = 3_000;
    private static final long API_INTERVAL_MS = 16_000;
    private static final long POLL_INTERVAL_MS = 30_000;
    private static final long ANALYSIS_WINDOW_MS = 6 * 60_000;
    private static final int MONITOR_NOTIFICATION = 1;
    private static final int RESULTS_NOTIFICATION = 2;
    static final String SETTINGS = "settings";
    static final String AUTO_UPLOAD = "autoUpload";

    static final String ENABLED = "monitorEnabled";
    private static final String MANUAL = "app.downloadcheck.MANUAL";
    static volatile boolean running;
    static volatile String status;
    private int latestStart;

    static void enqueue(Context context, String hash, String name, int operation) {
        context.startForegroundService(new Intent(context, DownloadService.class).setAction(MANUAL)
                .putExtra("hash", hash).putExtra("name", name).putExtra("operation", operation));
    }
    static final AtomicLong historyRevision = new AtomicLong();

    private static final class Candidate {
        final DownloadDirectory.Stamp stamp;
        final long readyAt;
        int readFailures;
        long retryAt;
        String unknownHash;
        String sourceHost;
        long sourceReadyAt;

        Candidate(DownloadDirectory.Stamp stamp, long readyAt) {
            this.stamp = stamp;
            this.readyAt = readyAt;
        }
    }

    private final Map<File, FileObserver> watchers = new HashMap<>();
    private final Map<String, Candidate> pending = new LinkedHashMap<>();
    private final Map<File, Long> filesBeingWritten = new ConcurrentHashMap<>();
    private final AtomicBoolean eventQueued = new AtomicBoolean();
    private final Runnable tick = this::reconcile;
    private volatile boolean stopped;
    private HandlerThread thread;
    private Handler worker;
    private History history;
    private SharedPreferences quota;
    private SharedPreferences settings;
    private File root;
    private boolean initialized;
    private boolean hasBaseline;
    private Map<String, DownloadDirectory.Stamp> observed;
    private long throttleBackoff = 60_000;
    private long networkBackoff = 20_000;
    private String waitingReason;

    @Override public IBinder onBind(Intent intent) {
        return null;
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        settings = getSharedPreferences(SETTINGS, MODE_PRIVATE);
        if (intent != null && STOP.equals(intent.getAction())) {
            settings.edit().putBoolean(ENABLED, false).apply();
            status = getString(R.string.off);
            stopSelf();
            return START_NOT_STICKY;
        }
        boolean manual = intent != null && MANUAL.equals(intent.getAction());
        if (intent != null && !manual) {
            settings.edit().putBoolean(ENABLED, true).apply();
        }
        running = settings.getBoolean(ENABLED, false);
        if (worker == null) {
            history = new History(this);
            quota = getSharedPreferences("quota", MODE_PRIVATE);
            waitingReason = getString(R.string.waiting);
            thread = new HandlerThread("Download monitor", android.os.Process.THREAD_PRIORITY_BACKGROUND);
            thread.start();
            worker = new Handler(thread.getLooper());
        }
        createChannels();
        Notification notification = foregroundNotification();
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(MONITOR_NOTIFICATION, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
        } else {
            startForeground(MONITOR_NOTIFICATION, notification);
        }

        worker.post(() -> {
            latestStart = startId;
            if (manual) {
                history.enqueue(intent.getStringExtra("hash"), intent.getStringExtra("name"),
                        intent.getIntExtra("operation", History.Manual.SHARE));
            } else {
                status = getString(R.string.opening);
            }
            reconcile();
        });
        return START_STICKY;
    }

    private void initialize() throws IOException, GeneralSecurityException {
        if (ApiKey.load(this).isEmpty()) {
            throw new GeneralSecurityException("API key is missing");
        }
        root = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS).getCanonicalFile();
        if (!root.isDirectory() && !root.mkdirs() && !root.isDirectory()) {
            throw new IOException("Download directory is unavailable");
        }
        observed = history.observedFiles();
        hasBaseline = history.hasBaseline();
        initialized = true;
    }

    private void reconcile() {
        if (stopped) {
            return;
        }
        int start = latestStart;
        History.Manual manual = history.nextManual();
        long nowWall = System.currentTimeMillis();
        if (manual != null) {
            long wait = Math.max(manual.ready, quota.getLong("nextRequest", 0)) - nowWall;
            if (wait <= 0) {
                checkManual(manual);
                schedule(500);
                return;
            }
            if (!running || !Environment.isExternalStorageManager()) {
                status = getString(R.string.awaiting);
                schedule(Math.min(wait, RECONCILE_MS));
                return;
            }
        }
        if (!running) {
            status = getString(R.string.off);
            stopSelf(start);
            return;
        }
        if (!Environment.isExternalStorageManager()) {
            stopWithStatus(getString(R.string.requires_files));
            return;
        }
        try {
            if (!initialized) {
                initialize();
            }
        } catch (GeneralSecurityException exception) {
            stopWithStatus(getString(R.string.key_again));
            return;
        } catch (IOException exception) {
            stopWithStatus(getString(R.string.unavailable));
            return;
        }

        DownloadDirectory snapshot = DownloadDirectory.read(root);
        if (snapshot.directories.isEmpty()) {
            status = getString(R.string.await_folder);
            schedule(RECONCILE_MS);
            return;
        }
        updateWatchers(snapshot.directories);
        if (!hasBaseline) {
            history.saveBaseline(snapshot.files);
            observed.putAll(snapshot.files);
            hasBaseline = true;
            snapshot = DownloadDirectory.read(root);
        }

        updateCandidates(snapshot);
        long now = SystemClock.elapsedRealtime();
        filesBeingWritten.entrySet().removeIf(entry -> entry.getValue() <= now);
        checkNext();
        if (manual != null) {
            long nextManual = Math.max(manual.ready, quota.getLong("nextRequest", 0));
            worker.postDelayed(tick, Math.max(1, nextManual - System.currentTimeMillis()));
        }
    }

    private void updateCandidates(DownloadDirectory snapshot) {
        if (snapshot.complete) {
            List<String> missing = new ArrayList<>();
            for (String path : observed.keySet()) {
                if (!snapshot.files.containsKey(path)) {
                    missing.add(path);
                }
            }
            for (String path : pending.keySet()) {
                if (!snapshot.files.containsKey(path) && !observed.containsKey(path)) {
                    missing.add(path);
                }
            }
            history.forgetMissing(missing);
            observed.keySet().removeAll(missing);
            pending.keySet().retainAll(snapshot.files.keySet());
        }

        long now = SystemClock.elapsedRealtime();
        for (Map.Entry<String, DownloadDirectory.Stamp> entry : snapshot.files.entrySet()) {
            String path = entry.getKey();
            DownloadDirectory.Stamp stamp = entry.getValue();
            Candidate candidate = pending.get(path);
            if (stamp.matches(observed.get(path))) {
                pending.remove(path);
            } else if (candidate == null || !stamp.matches(candidate.stamp)) {
                pending.put(path, new Candidate(stamp, now + SETTLE_MS));
            }
        }
    }

    private void checkNext() {
        if (stopped) {
            return;
        }
        if (pending.isEmpty()) {
            status = getString(R.string.on);
            schedule(RECONCILE_MS);
            return;
        }
        long now = SystemClock.elapsedRealtime();
        Set<String> domains = SiteExceptions.allDomains(settings);
        Set<String> formats = FileFormatExceptions.selected(settings);
        long sourceDelay = applyExceptions(domains, formats, now);
        if (sourceDelay == 0) {
            schedule(1);
            return;
        }
        long wait = quota.getLong("nextRequest", 0) - System.currentTimeMillis();
        if (wait > 0) {
            status = getString(R.string.queue_count, waitingReason, pending.size());
            schedule(Math.min(wait, sourceDelay));
            return;
        }

        long delay = sourceDelay;
        List<Map.Entry<String, Candidate>> queue = new ArrayList<>(pending.entrySet());
        queue.sort(java.util.Comparator.comparingInt(entry -> UploadPackage.priority(entry.getKey())));
        for (Map.Entry<String, Candidate> entry : queue) {
            Candidate candidate = entry.getValue();
            long ready = Math.max(candidate.readyAt, candidate.retryAt);
            if (!domains.isEmpty()) {
                ready = Math.max(ready, candidate.sourceReadyAt);
            }
            if (ready <= now) {
                if (deferWhileDownloading(new File(root, entry.getKey()), candidate)) {
                    delay = Math.min(delay, candidate.retryAt - now);
                    continue;
                }
                status = getString(R.string.checking);
                check(entry.getKey(), candidate);
                schedule(500);
                return;
            }
            delay = Math.min(delay, ready - now);
        }
        status = getString(R.string.settling, pending.size());
        schedule(delay);
    }

    private long applyExceptions(Set<String> domains, Set<String> formats, long now) {
        if (domains.isEmpty() && formats.isEmpty()) {
            return RECONCILE_MS;
        }
        long next = RECONCILE_MS;
        for (Map.Entry<String, Candidate> entry : pending.entrySet()) {
            String path = entry.getKey();
            Candidate candidate = entry.getValue();
            if (candidate.readyAt > now) {
                next = Math.min(next, candidate.readyAt - now);
                continue;
            }
            File file = new File(root, path);
            String format = FileFormatExceptions.match(file, candidate.stamp, formats);
            if (!format.isEmpty()) {
                if (history.submission(path, candidate.stamp) == null && !deferWhileDownloading(file, candidate)) {
                    skipByRule(path, candidate, null, format);
                    return 0;
                }
                continue;
            }
            if (domains.isEmpty()) {
                continue;
            }
            if (candidate.sourceReadyAt > now) {
                next = Math.min(next, candidate.sourceReadyAt - now);
                continue;
            }
            if (candidate.sourceHost == null) {
                String host = DownloadOrigin.host(getContentResolver(), file, candidate.stamp);
                long deadline = candidate.readyAt + SOURCE_GRACE_MS;
                if (host.isEmpty() && now < deadline) {
                    candidate.sourceReadyAt = deadline;
                    next = Math.min(next, deadline - now);
                    continue;
                }
                candidate.sourceHost = host;
            }
            if (SiteExceptions.matches(candidate.sourceHost, domains)
                    && candidate.stamp.matches(DownloadDirectory.stamp(file))
                    && history.submission(path, candidate.stamp) == null && !deferWhileDownloading(file, candidate)) {
                skipByRule(path, candidate, candidate.sourceHost, null);
                return 0;
            }
        }
        return next;
    }

    private boolean deferWhileDownloading(File file, Candidate candidate) {
        long now = SystemClock.elapsedRealtime();
        long writingUntil = filesBeingWritten.getOrDefault(file, 0L);
        if (writingUntil <= now && !DownloadOrigin.isPending(getContentResolver(), file)) {
            return false;
        }
        candidate.retryAt = Math.max(candidate.retryAt, now + SETTLE_MS);
        return true;
    }

    private String excludedOrigin(File file, Candidate candidate) {
        Set<String> domains = SiteExceptions.allDomains(settings);
        if (domains.isEmpty()) {
            return "";
        }
        String host = candidate.sourceHost;
        if (host == null || host.isEmpty()) {
            host = DownloadOrigin.host(getContentResolver(), file, candidate.stamp);
        }
        return SiteExceptions.matches(host, domains) ? host : "";
    }

    private boolean skipCurrentException(String path, Candidate candidate, File file) {
        String format = FileFormatExceptions.match(file, candidate.stamp, FileFormatExceptions.selected(settings));
        if (!format.isEmpty()) {
            skipByRule(path, candidate, null, format);
            return true;
        }
        String host = excludedOrigin(file, candidate);
        if (!host.isEmpty()) {
            skipByRule(path, candidate, host, null);
            return true;
        }
        return false;
    }

    private void skipByRule(String path, Candidate candidate, String sourceHost, String format) {
        if (candidate.unknownHash != null) {
            record(path, candidate, new VirusTotal.Report(candidate.unknownHash, "unknown", 0, 0, 0));
        } else {
            record(path, candidate, new VirusTotal.Report("", "excluded", 0, 0, 0), sourceHost, format);
        }
    }

    private void check(String path, Candidate candidate) {
        File file = new File(root, path);
        try {
            String apiKey = ApiKey.load(this);
            if (apiKey.isEmpty()) {
                stopWithStatus(getString(R.string.key_missing));
                return;
            }
            History.Submission submission = history.submission(path, candidate.stamp);
            if (submission != null) {
                pollAnalysis(path, candidate, submission, apiKey);
            } else if (candidate.unknownHash != null) {
                uploadUnknown(path, candidate, file, apiKey);
            } else {
                checkHash(path, candidate, file, apiKey);
            }
            throttleBackoff = 60_000;
            networkBackoff = 20_000;
        } catch (GeneralSecurityException exception) {
            stopWithStatus(getString(R.string.key_again));
        } catch (VirusTotal.ApiError exception) {
            if (exception.status == VirusTotal.BAD_KEY || exception.status == VirusTotal.FORBIDDEN) {
                stopWithStatus(getString(R.string.rejected));
            } else if (exception.status == VirusTotal.RATE_LIMIT) {
                waitFor(Math.max(throttleBackoff, exception.retryAfterMs), getString(R.string.rate_limit));
                throttleBackoff = Math.min(throttleBackoff * 2, 60 * 60_000);
            } else if (exception.status >= 500 || exception.status == 408) {
                retryConnection();
            } else {
                record(path, candidate, new VirusTotal.Report("", "error", 0, 0, 0));
            }
        } catch (IOException exception) {
            retryConnection();
        }
    }

    private void checkHash(String path, Candidate candidate, File file, String apiKey) throws IOException {
        String hash;
        try {
            if (!file.equals(file.getCanonicalFile()) || !candidate.stamp.matches(DownloadDirectory.stamp(file))) {
                pending.remove(path);
                return;
            }
            try (InputStream stream = Files.newInputStream(file.toPath(), LinkOption.NOFOLLOW_LINKS)) {
                hash = VirusTotal.sha256(stream);
            }
        } catch (IOException exception) {
            if (++candidate.readFailures >= 3) {
                record(path, candidate, new VirusTotal.Report("", "error", 0, 0, 0));
            } else {
                candidate.retryAt = SystemClock.elapsedRealtime() + RECONCILE_MS;
            }
            return;
        }
        if (stopped || !candidate.stamp.matches(DownloadDirectory.stamp(file))) {
            pending.remove(path);
            return;
        }
        if (deferWhileDownloading(file, candidate) || skipCurrentException(path, candidate, file)) {
            return;
        }
        VirusTotal.Report report = history.cached(hash);
        if (report == null) {
            waitFor(API_INTERVAL_MS, getString(R.string.waiting));
            report = VirusTotal.lookup(hash, apiKey);
        }
        if (candidate.stamp.matches(DownloadDirectory.stamp(file))) {
            if ("unknown".equals(report.verdict) && autoUploadAllowed()
                    && !UploadPackage.extension(file.getName()).isEmpty()
                    && candidate.stamp.size > 0 && candidate.stamp.size <= VirusTotal.MAX_UPLOAD_BYTES) {
                candidate.unknownHash = hash;
            } else {
                record(path, candidate, report);
            }
        }
    }

    private void uploadUnknown(String path, Candidate candidate, File file, String apiKey) throws IOException {
        String extension = UploadPackage.extension(file.getName());
        if (!autoUploadAllowed() || extension.isEmpty()) {
            record(path, candidate, new VirusTotal.Report(candidate.unknownHash, "unknown", 0, 0, 0));
            return;
        }
        File staged = File.createTempFile("upload-", ".tmp", getCacheDir());
        try {
            if (!stageFile(file, staged, candidate)) {
                pending.remove(path);
                return;
            }
            if (!autoUploadAllowed() || !UploadPackage.isPackage(staged, extension)) {
                record(path, candidate, new VirusTotal.Report(candidate.unknownHash, "unknown", 0, 0, 0));
                return;
            }
            if (deferWhileDownloading(file, candidate) || skipCurrentException(path, candidate, file)) {
                return;
            }
            long started = System.currentTimeMillis();
            history.saveSubmission(path, candidate.stamp, new History.Submission(candidate.unknownHash, "", started));
            waitFor(API_INTERVAL_MS, getString(R.string.waiting));
            status = getString(R.string.uploading);
            try {
                String analysisId = VirusTotal.upload(staged, extension, apiKey, this::autoUploadAllowed);
                history.saveSubmission(path, candidate.stamp,
                        new History.Submission(candidate.unknownHash, analysisId, started));
                candidate.retryAt = SystemClock.elapsedRealtime() + POLL_INTERVAL_MS;
            } catch (VirusTotal.NotSent exception) {
                history.deleteSubmission(path);
                throw exception;
            } catch (VirusTotal.ApiError exception) {
                if (exception.status == VirusTotal.RATE_LIMIT || exception.status == VirusTotal.BAD_KEY
                        || exception.status == VirusTotal.FORBIDDEN) {
                    history.deleteSubmission(path);
                }
                if (exception.status == 400 || exception.status == 413 || exception.status == 422) {
                    record(path, candidate, new VirusTotal.Report(candidate.unknownHash, "unknown", 0, 0, 0));
                } else {
                    throw exception;
                }
            }
        } finally {
            Files.deleteIfExists(staged.toPath());
        }
    }

    private boolean stageFile(File file, File staged, Candidate candidate) throws IOException {
        if (!file.equals(file.getCanonicalFile()) || !candidate.stamp.matches(DownloadDirectory.stamp(file))) {
            return false;
        }
        try (InputStream input = Files.newInputStream(file.toPath(), LinkOption.NOFOLLOW_LINKS);
             OutputStream output = Files.newOutputStream(staged.toPath())) {
            byte[] buffer = new byte[64 * 1024];
            long total = 0;
            int count;
            while ((count = input.read(buffer)) != -1) {
                total += count;
                if (total > candidate.stamp.size || stopped) {
                    return false;
                }
                output.write(buffer, 0, count);
            }
        }
        try (InputStream input = Files.newInputStream(staged.toPath())) {
            return candidate.unknownHash.equals(VirusTotal.sha256(input));
        }
    }

    private boolean autoUploadAllowed() {
        return !stopped && settings.getBoolean(AUTO_UPLOAD, false);
    }

    private void pollAnalysis(String path, Candidate candidate, History.Submission submission, String apiKey)
            throws IOException {
        waitFor(API_INTERVAL_MS, getString(R.string.waiting));
        VirusTotal.Report report;
        if (submission.analysisId.isEmpty()) {
            report = VirusTotal.lookup(submission.hash, apiKey);
        } else {
            try {
                report = VirusTotal.getAnalysis(submission.hash, submission.analysisId, apiKey);
            } catch (VirusTotal.ApiError exception) {
                if (exception.status != VirusTotal.NOT_FOUND) {
                    throw exception;
                }
                history.saveSubmission(path, candidate.stamp,
                        new History.Submission(submission.hash, "", submission.sentAt));
                candidate.retryAt = SystemClock.elapsedRealtime() + POLL_INTERVAL_MS;
                return;
            }
        }
        boolean awaiting = "in_progress".equals(report.verdict) || "unknown".equals(report.verdict)
                || (submission.analysisId.isEmpty() && "no_results".equals(report.verdict));
        if (!awaiting) {
            record(path, candidate, report);
        } else if (System.currentTimeMillis() - submission.sentAt >= ANALYSIS_WINDOW_MS) {
            String verdict = "unknown".equals(report.verdict) ? "unknown" : "in_progress";
            record(path, candidate, new VirusTotal.Report(submission.hash, verdict, 0, 0, 0));
        } else {
            candidate.retryAt = SystemClock.elapsedRealtime() + POLL_INTERVAL_MS;
        }
    }

    private void checkManual(History.Manual job) {
        status = getString(R.string.checking);
        VirusTotal.Report report;
        try {
            String key = ApiKey.load(this);
            if (key.isEmpty()) {
                stopWithStatus(getString(R.string.key_missing));
                return;
            }
            long now = System.currentTimeMillis();
            if (!job.analysis.isEmpty()) {
                waitFor(API_INTERVAL_MS, getString(R.string.waiting));
                report = VirusTotal.getAnalysis(job.hash, job.analysis, key);
                if ("in_progress".equals(report.verdict) && now - job.sent < ANALYSIS_WINDOW_MS) {
                    history.awaitAnalysis(job.hash, job.analysis, job.sent, now + POLL_INTERVAL_MS);
                    return;
                }
            } else if (job.operation == History.Manual.RESCAN) {
                waitFor(API_INTERVAL_MS, getString(R.string.waiting));
                String id = VirusTotal.rescan(job.hash, key);
                history.awaitAnalysis(job.hash, id, now, now + POLL_INTERVAL_MS);
                return;
            } else {
                report = job.operation == History.Manual.SHARE ? history.cached(job.hash) : null;
                if (report == null) {
                    waitFor(API_INTERVAL_MS, getString(R.string.waiting));
                    report = VirusTotal.lookup(job.hash, key);
                }
            }
            throttleBackoff = 60_000;
            networkBackoff = 20_000;
        } catch (GeneralSecurityException exception) {
            stopWithStatus(getString(R.string.key_again));
            return;
        } catch (VirusTotal.ApiError exception) {
            if (exception.status == VirusTotal.RATE_LIMIT) {
                waitFor(Math.max(throttleBackoff, exception.retryAfterMs), getString(R.string.rate_limit));
                throttleBackoff = Math.min(throttleBackoff * 2, 60 * 60_000);
                return;
            }
            if (exception.status >= 500 || exception.status == 408) {
                retryConnection();
                return;
            }
            String verdict = exception.status == VirusTotal.NOT_FOUND ? "unknown" : "error";
            report = new VirusTotal.Report(job.hash, verdict, 0, 0, 0);
        } catch (IOException exception) {
            retryConnection();
            return;
        }
        long id = history.record(job.name, null, report, null, null);
        historyRevision.incrementAndGet();
        notifyResult(id, job.name, report, false);
    }

    private void retryConnection() {
        waitFor(networkBackoff, getString(R.string.offline));
        networkBackoff = Math.min(networkBackoff * 2, 10 * 60_000);
    }

    private void waitFor(long delay, String reason) {
        quota.edit().putLong("nextRequest", System.currentTimeMillis() + delay).apply();
        waitingReason = reason;
    }

    private void record(String path, Candidate candidate, VirusTotal.Report report) {
        record(path, candidate, report, null, null);
    }

    private void record(String path, Candidate candidate, VirusTotal.Report report, String sourceHost, String skippedFormat) {
        if (stopped) {
            return;
        }
        long id = history.record(path, candidate.stamp, report, sourceHost, skippedFormat);
        observed.put(path, candidate.stamp);
        pending.remove(path);
        historyRevision.incrementAndGet();
        if (sourceHost == null && skippedFormat == null) {
            notifyResult(id, path, report, true);
        }
    }

    private void updateWatchers(List<File> directories) {
        Set<File> current = new HashSet<>(directories);
        watchers.entrySet().removeIf(entry -> {
            if (current.contains(entry.getKey())) {
                return false;
            }
            entry.getValue().stopWatching();
            return true;
        });
        for (File directory : current) {
            if (!watchers.containsKey(directory)) {
                FileObserver observer = new FileObserver(directory, FileObserver.CLOSE_WRITE | FileObserver.CREATE | FileObserver.MODIFY
                        | FileObserver.MOVED_TO | FileObserver.MOVED_FROM | FileObserver.DELETE
                        | FileObserver.DELETE_SELF | FileObserver.MOVE_SELF) {
                    @Override public void onEvent(int event, String path) {
                        if (stopped) {
                            return;
                        }
                        if (path != null && DownloadDirectory.isDownloadName(path)) {
                            File file = new File(directory, path);
                            if ((event & (FileObserver.CLOSE_WRITE | FileObserver.MOVED_TO | FileObserver.MOVED_FROM
                                    | FileObserver.DELETE)) != 0) {
                                filesBeingWritten.remove(file);
                            } else if ((event & (FileObserver.CREATE | FileObserver.MODIFY)) != 0 && file.isFile()) {
                                filesBeingWritten.put(file, SystemClock.elapsedRealtime() + WRITE_EVENT_TIMEOUT_MS);
                                return;
                            }
                        }
                        if (eventQueued.compareAndSet(false, true)) {
                            worker.postDelayed(() -> {
                                eventQueued.set(false);
                                reconcile();
                            }, 750);
                        }
                    }
                };
                observer.startWatching();
                watchers.put(directory, observer);
            }
        }
    }

    private void schedule(long delay) {
        if (!stopped) {
            worker.removeCallbacks(tick);
            worker.postDelayed(tick, delay);
        }
    }

    private void stopWithStatus(String reason) {
        status = reason;
        stopped = true;
        stopSelf();
    }

    private void createChannels() {
        NotificationManager manager = getSystemService(NotificationManager.class);
        manager.createNotificationChannel(new NotificationChannel(MONITOR_CHANNEL,
                getString(R.string.channel_monitor), NotificationManager.IMPORTANCE_LOW));
        manager.createNotificationChannel(new NotificationChannel(RESULTS_CHANNEL,
                getString(R.string.channel_results), NotificationManager.IMPORTANCE_LOW));
        manager.createNotificationChannel(new NotificationChannel(ALERTS_CHANNEL,
                getString(R.string.channel_alerts), NotificationManager.IMPORTANCE_HIGH));
    }

    private PendingIntent openApp() {
        return PendingIntent.getActivity(this, 0, new Intent(this, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP), PendingIntent.FLAG_IMMUTABLE);
    }

    private Notification foregroundNotification() {
        PendingIntent stop = PendingIntent.getService(this, 0,
                new Intent(this, DownloadService.class).setAction(STOP), PendingIntent.FLAG_IMMUTABLE);
        return new Notification.Builder(this, MONITOR_CHANNEL)
                .setSmallIcon(R.drawable.ic_check)
                .setContentTitle("Download Check")
                .setContentText(running ? getString(R.string.monitoring) : getString(R.string.checking))
                .setOngoing(true)
                .setContentIntent(openApp())
                .addAction(new Notification.Action.Builder(null, getString(R.string.stop), stop).build())
                .build();
    }

    private void notifyResult(long id, String path, VirusTotal.Report report, boolean local) {
        boolean alert = report.highRisk();
        String label = ReportText.summary(this, report);
        String details = ReportText.details(this, report);
        String channel = alert ? ALERTS_CHANNEL : RESULTS_CHANNEL;
        Notification.Builder notification = new Notification.Builder(this, channel)
                .setSmallIcon(R.drawable.ic_check)
                .setContentTitle(label)
                .setContentText(new File(path).getName())
                .setStyle(new Notification.BigTextStyle().bigText(path + "\n" + label + "\n" + details))
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setAutoCancel(true)
                .setContentIntent(openApp());
        if (local && alert && report.malicious > 0) {
            Intent delete = new Intent(this, DeleteFileActivity.class)
                    .setData(Uri.fromParts("downloadcheck", Long.toString(id), null));
            PendingIntent action = PendingIntent.getActivity(this, 0, delete, PendingIntent.FLAG_IMMUTABLE);
            Notification.Action.Builder button = new Notification.Action.Builder(null, getString(R.string.delete_file), action)
                    .setSemanticAction(Notification.Action.SEMANTIC_ACTION_DELETE);
            if (Build.VERSION.SDK_INT >= 31) {
                button.setAuthenticationRequired(true);
            }
            notification.addAction(button.build());
        }
        getSystemService(NotificationManager.class).notify(alert ? Long.toString(id) : null,
                alert ? RESULTS_NOTIFICATION + 1 : RESULTS_NOTIFICATION, notification.build());
    }

    static void dismissDetection(android.content.Context context, long id) {
        context.getSystemService(NotificationManager.class).cancel(Long.toString(id), RESULTS_NOTIFICATION + 1);
    }

    @Override public void onDestroy() {
        stopped = true;
        running = false;
        if (worker != null) {
            worker.removeCallbacksAndMessages(null);
            worker.post(() -> {
                for (FileObserver observer : watchers.values()) {
                    observer.stopWatching();
                }
                if (history != null) {
                    history.close();
                }
            });
            thread.quitSafely();
        }
        super.onDestroy();
    }
}
