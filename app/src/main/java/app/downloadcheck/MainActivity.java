package app.downloadcheck;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.NotificationManager;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.content.res.ColorStateList;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.text.InputType;
import android.text.TextUtils;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.security.GeneralSecurityException;
import java.text.DateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;

public final class MainActivity extends Activity {
    private static final int BACKGROUND = 0xff141818;
    private static final int PANEL = 0xff1c2221;
    private static final int RAISED = 0xff282f2d;
    private static final int HAIRLINE = 0x19f0f4f1;
    private static final int TEXT = 0xfff0f4f1;
    private static final int SECONDARY = 0xffbac5c0;
    private static final int MUTED = 0xff9aa9a1;
    private static final int ACCENT = 0xffa8e7cd;
    private static final int GREEN = 0xff73dfa3;
    private static final int ALERT = 0xffffae9e;
    private static final Typeface REGULAR = Typeface.create("sans-serif", Typeface.NORMAL);
    private static final Typeface MEDIUM = Typeface.create("sans-serif-medium", Typeface.NORMAL);
    private static final String API_KEY_URL = "https://www.virustotal.com/gui/my-apikey";
    private static final String VIRUSTOTAL_URL = "https://www.virustotal.com/gui/home/upload";

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ExecutorService database = Executors.newSingleThreadExecutor();
    private final Runnable refresh = this::refresh;
    private long displayedRevision = -1;
    private boolean loadingHistory;
    private boolean settingsOpen;
    private TextView monitorStatus;
    private View statusDot;
    private ScanMark scanMark;
    private Button monitorButton;
    private Button fileAccess;
    private Button notificationAccess;
    private EditText apiKey;
    private TextView keyStatus;
    private ImageView savedMark;
    private TextView siteCount;
    private TextView formatCount;
    private UpdateDialog updates;
    private View settingsHeader;
    private ImageView settingsChevron;
    private LinearLayout settingsDetails;
    private LinearLayout results;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setClipToPadding(false);
        scroll.setOnApplyWindowInsetsListener((view, insets) -> {
            android.graphics.Insets bars = insets.getInsets(WindowInsets.Type.systemBars()
                    | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            return WindowInsets.CONSUMED;
        });

        LinearLayout content = column();
        content.setPadding(dp(20), dp(16), dp(20), dp(28));
        content.setFocusableInTouchMode(true);
        scroll.addView(content);
        setContentView(scroll);

        LinearLayout header = row();
        updates = new UpdateDialog(this);
        wide(header, label("Download Check", 18, TEXT, MEDIUM), 0);
        Button update = button(getString(R.string.updates), false, view -> updates.check());
        update.setTextColor(ACCENT);
        update.setBackground(ripple(BACKGROUND, 8, 0));
        update.setPadding(dp(8), 0, dp(4), 0);
        header.addView(update);
        add(content, header, 0);
        add(content, monitorPanel(), 8);
        add(content, settingsPanel(), 16);
        TextView exceptions = label(getString(R.string.exceptions), 20, TEXT, MEDIUM);
        exceptions.setAccessibilityHeading(true);
        add(content, exceptions, 20);
        LinearLayout rules = panel(0);
        siteCount = exceptionRow(rules, R.drawable.ic_site, getString(R.string.sites), this::showSiteExceptions);
        rule(rules, 0);
        formatCount = exceptionRow(rules, R.drawable.ic_file, getString(R.string.formats), this::showFormatExceptions);
        add(content, rules, 10);
        updateCounts();

        TextView historyTitle = label(getString(R.string.history), 22, TEXT, MEDIUM);
        historyTitle.setAccessibilityHeading(true);
        add(content, historyTitle, 28);
        results = column();
        add(content, results, 12);
        setSettingsOpen(state == null ? !ApiKey.isSaved(this) : state.getBoolean("settingsOpen"));
        content.requestFocus();
        scroll.requestApplyInsets();
    }

    private View monitorPanel() {
        LinearLayout monitor = panel(16);
        LinearLayout top = row();
        LinearLayout info = column();
        TextView title = label(getString(R.string.downloads), 32, TEXT, MEDIUM);
        title.setAccessibilityHeading(true);
        add(info, title, 0);
        LinearLayout state = row();
        statusDot = new View(this);
        state.addView(statusDot, new LinearLayout.LayoutParams(dp(8), dp(8)));
        monitorStatus = label(getString(R.string.off), 14, SECONDARY, REGULAR);
        monitorStatus.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        wide(state, monitorStatus, 8);
        add(info, state, 8);
        wide(top, info, 0);
        scanMark = new ScanMark();
        LinearLayout.LayoutParams illustration = new LinearLayout.LayoutParams(dp(76), dp(76));
        illustration.setMarginStart(dp(12));
        top.addView(scanMark, illustration);
        add(monitor, top, 0);

        monitorButton = button(getString(R.string.start_monitor), true, view -> toggleMonitor());
        add(monitor, monitorButton, 16);
        fileAccess = button(getString(R.string.allow_files), false, view -> requestFileAccess());
        add(monitor, fileAccess, 8);
        notificationAccess = button(getString(R.string.allow_notifications), false, view -> requestNotifications());
        add(monitor, notificationAccess, 8);
        return monitor;
    }

    private View settingsPanel() {
        LinearLayout panel = panel(0);
        LinearLayout header = row();
        header.setPadding(dp(16), dp(12), dp(16), dp(12));
        header.setMinimumHeight(dp(64));
        LinearLayout title = column();
        add(title, label(getString(R.string.api_key), 16, TEXT, MEDIUM), 0);
        LinearLayout status = row();
        savedMark = icon(status, R.drawable.ic_saved, GREEN, 17, 0);
        keyStatus = label("", 14, MUTED, REGULAR);
        wide(status, keyStatus, 0);
        add(title, status, 4);
        wide(header, title, 0);
        settingsChevron = icon(header, R.drawable.ic_chevron, MUTED, 20, 8);
        clickSurface(header, PANEL, 16, view -> setSettingsOpen(!settingsOpen));
        settingsHeader = header;
        add(panel, header, 0);

        settingsDetails = column();
        settingsDetails.setPadding(dp(16), 0, dp(16), dp(16));
        rule(settingsDetails, 0);
        apiKey = new EditText(this);
        apiKey.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        apiKey.setTypeface(REGULAR);
        apiKey.setSingleLine();
        apiKey.setTextSize(16);
        apiKey.setTextColor(TEXT);
        apiKey.setHintTextColor(MUTED);
        apiKey.setPadding(dp(12), dp(8), dp(12), dp(8));
        apiKey.setMinHeight(dp(48));
        apiKey.setBackground(shape(RAISED, 8, HAIRLINE));
        apiKey.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        apiKey.setSaveEnabled(false);
        add(settingsDetails, apiKey, 12);

        LinearLayout actions = row();
        wide(actions, button(getString(R.string.save), false, view -> saveKey()), 0);
        Button getKey = button(getString(R.string.get_key), false, view -> openUrl(API_KEY_URL));
        styleButton(getKey, false, true);
        wide(actions, getKey, 8);
        add(settingsDetails, actions, 8);
        add(panel, settingsDetails, 0);
        rule(panel, 0);
        Switch upload = autoUploadSwitch();
        upload.setPadding(dp(16), dp(8), dp(16), dp(8));
        add(panel, upload, 0);
        updateKeyHint();
        return panel;
    }

    private TextView exceptionRow(LinearLayout parent, int drawable, String name, Runnable show) {
        LinearLayout item = row();
        item.setPadding(dp(16), dp(10), dp(16), dp(10));
        item.setMinimumHeight(dp(54));
        icon(item, drawable, ACCENT, 20, 0);
        wide(item, label(name, 15, TEXT, REGULAR), 12);
        TextView count = label("", 14, MUTED, REGULAR);
        item.addView(count);
        icon(item, R.drawable.ic_chevron, MUTED, 18, 8);
        clickSurface(item, PANEL, 16, view -> show.run());
        add(parent, item, 0);
        return count;
    }

    private void updateCounts() {
        SharedPreferences preferences = getSharedPreferences(DownloadService.SETTINGS, MODE_PRIVATE);
        int sites = SiteExceptions.customDomains(preferences).size();
        if (preferences.getBoolean(SiteExceptions.PINTEREST, false)) {
            sites++;
        }
        siteCount.setText(Integer.toString(sites));
        formatCount.setText(Integer.toString(FileFormatExceptions.selected(preferences).size()));
    }

    private void showSiteExceptions() {
        SharedPreferences preferences = getSharedPreferences(DownloadService.SETTINGS, MODE_PRIVATE);
        Set<String> domains = SiteExceptions.customDomains(preferences);
        ScrollView scroll = new ScrollView(this);
        LinearLayout content = column();
        content.setPadding(dp(24), 0, dp(24), dp(12));
        content.setFocusableInTouchMode(true);
        scroll.addView(content);
        add(content, label(getString(R.string.origin_hint),
                14, SECONDARY, REGULAR), 4);

        Switch pinterest = new Switch(this);
        pinterest.setText("Pinterest");
        pinterest.setTextColor(TEXT);
        pinterest.setTextSize(16);
        pinterest.setMinHeight(dp(48));
        pinterest.setChecked(preferences.getBoolean(SiteExceptions.PINTEREST, false));
        pinterest.setOnCheckedChangeListener((view, enabled) -> preferences.edit()
                .putBoolean(SiteExceptions.PINTEREST, enabled).apply());
        add(content, pinterest, 4);
        add(content, label(getString(R.string.pinterest), 13, SECONDARY, REGULAR), 0);
        rule(content, 16);

        EditText input = new EditText(this);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        input.setSingleLine();
        input.setTextSize(15);
        input.setTextColor(TEXT);
        input.setHintTextColor(MUTED);
        input.setHint(getString(R.string.domain));
        input.setPadding(dp(12), dp(8), dp(12), dp(8));
        input.setMinHeight(dp(48));
        input.setBackground(shape(RAISED, 8, HAIRLINE));
        add(content, input, 12);
        LinearLayout domainList = column();
        add(content, button(getString(R.string.add_site), false, view -> {
            String domain = SiteExceptions.fromInput(input.getText().toString());
            if (domain.isEmpty()) {
                input.setError(getString(R.string.invalid_site));
                return;
            }
            if ("pinterest.com".equals(domain) || "www.pinterest.com".equals(domain)) {
                pinterest.setChecked(true);
            } else if (!domains.add(domain)) {
                input.setError(getString(R.string.duplicate_site));
                return;
            } else {
                SiteExceptions.saveCustomDomains(preferences, domains);
                showDomains(domainList, preferences, domains);
            }
            input.setText("");
            getSystemService(InputMethodManager.class).hideSoftInputFromWindow(input.getWindowToken(), 0);
        }), 8);
        add(content, domainList, 8);
        showDomains(domainList, preferences, domains);
        content.requestFocus();
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(getString(R.string.sites))
                .setView(scroll)
                .setOnDismissListener(ignored -> updateCounts())
                .setPositiveButton(getString(R.string.done), null)
                .show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setAllCaps(false);
    }

    private void showDomains(LinearLayout list, SharedPreferences preferences, Set<String> domains) {
        List<String> ordered = new ArrayList<>(domains);
        Collections.sort(ordered);
        showRuleRows(list, ordered, domain -> {
            domains.remove(domain);
            SiteExceptions.saveCustomDomains(preferences, domains);
            showDomains(list, preferences, domains);
        });
    }

    private void showFormatExceptions() {
        SharedPreferences preferences = getSharedPreferences(DownloadService.SETTINGS, MODE_PRIVATE);
        Set<String> formats = FileFormatExceptions.selected(preferences);
        ScrollView scroll = new ScrollView(this);
        LinearLayout content = column();
        content.setPadding(dp(24), 0, dp(24), dp(12));
        content.setFocusableInTouchMode(true);
        scroll.addView(content);
        add(content, label(getString(R.string.image_hint), 14, SECONDARY, REGULAR), 4);

        Map<String, Switch> switches = new HashMap<>();
        for (String format : FileFormatExceptions.IMAGE_FORMATS) {
            Switch toggle = new Switch(this);
            toggle.setText("jpeg".equals(format) ? "JPEG (.jpg, .jpeg)" : FileFormatExceptions.label(format));
            toggle.setTextColor(TEXT);
            toggle.setTextSize(16);
            toggle.setMinHeight(dp(48));
            toggle.setChecked(formats.contains(format));
            toggle.setOnCheckedChangeListener((view, enabled) -> {
                if (enabled) {
                    formats.add(format);
                } else {
                    formats.remove(format);
                }
                FileFormatExceptions.save(preferences, formats);
            });
            switches.put(format, toggle);
            add(content, toggle, 0);
        }
        rule(content, 8);
        add(content, label(getString(R.string.custom), 16, TEXT, MEDIUM), 12);
        add(content, label(getString(R.string.custom_hint), 13, SECONDARY, REGULAR), 4);

        EditText input = new EditText(this);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
        input.setSingleLine();
        input.setTextSize(15);
        input.setTextColor(TEXT);
        input.setHintTextColor(MUTED);
        input.setHint(getString(R.string.extension));
        input.setPadding(dp(12), dp(8), dp(12), dp(8));
        input.setMinHeight(dp(48));
        input.setBackground(shape(RAISED, 8, HAIRLINE));
        add(content, input, 12);
        LinearLayout customList = column();
        add(content, button(getString(R.string.add_format), false, view -> {
            String format = FileFormatExceptions.fromInput(input.getText().toString());
            if (format.isEmpty()) {
                input.setError(getString(R.string.invalid_format));
                return;
            }
            if (formats.contains(format)) {
                input.setError(getString(R.string.duplicate_format));
                return;
            }
            Switch image = switches.get(format);
            if (image != null) {
                image.setChecked(true);
            } else {
                formats.add(format);
                FileFormatExceptions.save(preferences, formats);
                showCustomFormats(customList, preferences, formats);
            }
            input.setText("");
            getSystemService(InputMethodManager.class).hideSoftInputFromWindow(input.getWindowToken(), 0);
        }), 8);
        add(content, customList, 8);
        showCustomFormats(customList, preferences, formats);
        content.requestFocus();
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(getString(R.string.formats))
                .setView(scroll)
                .setOnDismissListener(ignored -> updateCounts())
                .setPositiveButton(getString(R.string.done), null)
                .show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setAllCaps(false);
    }

    private void showCustomFormats(LinearLayout list, SharedPreferences preferences, Set<String> formats) {
        List<String> custom = new ArrayList<>();
        for (String format : formats) {
            if (!FileFormatExceptions.IMAGE_FORMATS.contains(format)) {
                custom.add(FileFormatExceptions.label(format));
            }
        }
        Collections.sort(custom);
        showRuleRows(list, custom, entry -> {
            formats.remove(entry.substring(1));
            FileFormatExceptions.save(preferences, formats);
            showCustomFormats(list, preferences, formats);
        });
    }

    private void showRuleRows(LinearLayout list, List<String> rules, Consumer<String> removeRule) {
        list.removeAllViews();
        for (String rule : rules) {
            rule(list, 0);
            LinearLayout line = row();
            wide(line, label(rule, 14, TEXT, REGULAR), 0);
            Button remove = button(getString(R.string.remove), false, view -> removeRule.accept(rule));
            styleButton(remove, false, true);
            remove.setContentDescription(getString(R.string.remove_rule, rule));
            line.addView(remove);
            add(list, line, 0);
        }
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        state.putBoolean("settingsOpen", settingsOpen);
        super.onSaveInstanceState(state);
    }

    @Override protected void onResume() {
        super.onResume();
        updates.resume();
        refresh();
    }

    @Override protected void onPause() {
        ui.removeCallbacks(refresh);
        super.onPause();
    }

    @Override protected void onDestroy() {
        updates.close();
        database.shutdownNow();
        super.onDestroy();
    }

    private void refresh() {
        ui.removeCallbacks(refresh);
        String status = DownloadService.status == null ? getString(R.string.off) : DownloadService.status;
        if (!TextUtils.equals(status, monitorStatus.getText())) {
            monitorStatus.setText(status);
        }
        boolean running = DownloadService.running;
        String command = running ? getString(R.string.stop_monitor) : getString(R.string.start_monitor);
        if (statusDot.getBackground() == null || !TextUtils.equals(command, monitorButton.getText())) {
            monitorButton.setText(command);
            styleButton(monitorButton, !running, false);
            statusDot.setBackground(shape(running ? ACCENT : MUTED, 4, 0));
            scanMark.active = running;
            scanMark.invalidate();
        }
        fileAccess.setVisibility(Environment.isExternalStorageManager() ? View.GONE : View.VISIBLE);
        notificationAccess.setVisibility(getSystemService(NotificationManager.class).areNotificationsEnabled()
                ? View.GONE : View.VISIBLE);
        loadHistory();
        ui.postDelayed(refresh, 1_000);
    }

    private void toggleMonitor() {
        Intent service = new Intent(this, DownloadService.class);
        if (DownloadService.running) {
            DownloadService.status = getString(R.string.off);
            getSharedPreferences(DownloadService.SETTINGS, MODE_PRIVATE).edit()
                    .putBoolean(DownloadService.ENABLED, false).apply();
            stopService(service);
        } else if (!ApiKey.isSaved(this)) {
            setSettingsOpen(true);
            apiKey.requestFocus();
            toast(getString(R.string.need_key));
        } else if (!Environment.isExternalStorageManager()) {
            requestFileAccess();
        } else {
            startForegroundService(service);
        }
    }

    private void saveKey() {
        String entered = apiKey.getText().toString().trim();
        if (!entered.matches("[A-Fa-f0-9]{64}")) {
            apiKey.setError(getString(R.string.invalid_key));
            return;
        }
        try {
            ApiKey.save(this, entered);
            apiKey.setText("");
            getSystemService(InputMethodManager.class).hideSoftInputFromWindow(apiKey.getWindowToken(), 0);
            setSettingsOpen(false);
            updateKeyHint();
            if (!DownloadService.running) {
                DownloadService.status = getString(R.string.off);
            }
            toast(getString(R.string.saved));
        } catch (GeneralSecurityException exception) {
            toast(getString(R.string.save_error));
        }
    }

    private void updateKeyHint() {
        boolean saved = ApiKey.isSaved(this);
        apiKey.setHint(saved ? getString(R.string.replace_key) : getString(R.string.paste_key));
        savedMark.setVisibility(saved ? View.VISIBLE : View.GONE);
        keyStatus.setPadding(saved ? dp(6) : 0, 0, 0, 0);
        keyStatus.setTextColor(saved ? GREEN : SECONDARY);
        keyStatus.setText(saved ? getString(R.string.saved) : getString(R.string.add_key));
    }

    private void setSettingsOpen(boolean open) {
        settingsOpen = open;
        settingsDetails.setVisibility(open ? View.VISIBLE : View.GONE);
        settingsChevron.setRotation(open ? 270 : 90);
        settingsHeader.setStateDescription(open ? getString(R.string.expanded) : getString(R.string.collapsed));
    }

    private void requestFileAccess() {
        try {
            startActivity(new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                    Uri.fromParts("package", getPackageName(), null)));
        } catch (ActivityNotFoundException exception) {
            startActivity(new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION));
        }
    }

    private void requestNotifications() {
        if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
                && (!getPreferences(MODE_PRIVATE).getBoolean("askedNotifications", false)
                || shouldShowRequestPermissionRationale(Manifest.permission.POST_NOTIFICATIONS))) {
            getPreferences(MODE_PRIVATE).edit().putBoolean("askedNotifications", true).apply();
            requestPermissions(new String[] {Manifest.permission.POST_NOTIFICATIONS}, 1);
        } else {
            startActivity(new Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                    .putExtra(Settings.EXTRA_APP_PACKAGE, getPackageName()));
        }
    }

    private Switch autoUploadSwitch() {
        SharedPreferences preferences = getSharedPreferences(DownloadService.SETTINGS, MODE_PRIVATE);
        Switch toggle = new Switch(this);
        toggle.setText(getString(R.string.auto_upload));
        toggle.setTextColor(TEXT);
        toggle.setTextSize(14);
        toggle.setTypeface(MEDIUM);
        toggle.setSwitchPadding(dp(8));
        toggle.setMinHeight(dp(48));
        toggle.setSaveEnabled(false);
        toggle.setChecked(preferences.getBoolean(DownloadService.AUTO_UPLOAD, false));
        toggle.setOnCheckedChangeListener((view, enabled) -> {
            if (!enabled) {
                preferences.edit().putBoolean(DownloadService.AUTO_UPLOAD, false).apply();
                return;
            }
            AlertDialog consent = new AlertDialog.Builder(this)
                    .setTitle(getString(R.string.upload_question))
                    .setMessage(R.string.upload_consent)
                    .setPositiveButton(getString(R.string.allow), (dialog, which) -> preferences.edit()
                            .putBoolean(DownloadService.AUTO_UPLOAD, true).apply())
                    .setNegativeButton(getString(R.string.cancel), (dialog, which) -> toggle.setChecked(false))
                    .setOnCancelListener(dialog -> toggle.setChecked(false))
                    .show();
            consent.getButton(AlertDialog.BUTTON_NEGATIVE).setAllCaps(false);
            consent.getButton(AlertDialog.BUTTON_POSITIVE).setAllCaps(false);
        });
        return toggle;
    }

    private void loadHistory() {
        long revision = DownloadService.historyRevision.get();
        if (loadingHistory || displayedRevision == revision) {
            return;
        }
        loadingHistory = true;
        database.execute(() -> {
            List<History.Entry> recent;
            try (History history = new History(this)) {
                recent = history.recent();
            }
            ui.post(() -> {
                loadingHistory = false;
                if (!isDestroyed()) {
                    displayedRevision = revision;
                    showHistory(recent);
                }
            });
        });
    }

    private void showHistory(List<History.Entry> recent) {
        results.removeAllViews();
        LinearLayout list = panel(0);
        list.setClipToOutline(true);
        if (recent.isEmpty()) {
            LinearLayout empty = column();
            empty.setPadding(dp(16), dp(16), dp(16), dp(16));
            add(empty, label(getString(R.string.no_checks), 16, TEXT, MEDIUM), 0);
            add(empty, label(getString(R.string.empty_hint),
                    14, SECONDARY, REGULAR), 4);
            add(list, empty, 0);
        }
        DateFormat date = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT,
                getResources().getConfiguration().getLocales().get(0));
        for (History.Entry entry : recent) {
            if (list.getChildCount() > 0) {
                rule(list, 0);
            }
            add(list, resultRow(entry, date.format(new Date(entry.checkedAt))), 0);
        }
        add(results, list, 0);
    }

    private View resultRow(History.Entry entry, String date) {
        LinearLayout row = row();
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(16), dp(12), dp(16), dp(12));
        icon(row, R.drawable.ic_file, MUTED, 20, 0);
        LinearLayout details = column();
        TextView name = label(entry.path, 15, TEXT, MEDIUM);
        name.setMaxLines(2);
        name.setEllipsize(TextUtils.TruncateAt.END);
        add(details, name, 0);
        String result = ReportText.summary(this, entry.report);
        if (entry.sourceHost != null) {
            result += " · " + entry.sourceHost;
        } else if (entry.skippedFormat != null) {
            result += " · " + FileFormatExceptions.label(entry.skippedFormat);
        }
        int color = entry.report.highRisk() ? ALERT : entry.report.hasDetections() ? 0xffffd18c : SECONDARY;
        add(details, label(result, 13, color, REGULAR), 4);
        String info = ReportText.details(this, entry.report);
        if (!info.isEmpty()) {
            TextView extra = label(info, 13, SECONDARY, REGULAR);
            extra.setMaxLines(4);
            extra.setEllipsize(TextUtils.TruncateAt.END);
            add(details, extra, 4);
        }
        add(details, label(getString(entry.deleted ? R.string.deleted_at : R.string.checked_at, date),
                12, MUTED, REGULAR), 4);
        wide(row, details, 12);
        if (entry.report.hash.matches("[a-f0-9]{64}")) {
            icon(row, R.drawable.ic_chevron, MUTED, 20, 8);
            clickSurface(row, PANEL, 0, view -> showReport(entry));
        }
        return row;
    }

    private void showReport(History.Entry entry) {
        VirusTotal.Report report = entry.report;
        boolean unknown = "unknown".equals(report.verdict);
        String text = ReportText.summary(this, report) + "\n" + ReportText.details(this, report);
        AlertDialog.Builder builder = new AlertDialog.Builder(this)
                .setTitle(entry.path)
                .setMessage(text.trim())
                .setNegativeButton(R.string.close, null)
                .setNeutralButton(unknown ? R.string.upload_page : R.string.view_report,
                        (dialog, which) -> openUrl(unknown ? VIRUSTOTAL_URL : VirusTotal.REPORT_URL + report.hash));
        builder.setPositiveButton(R.string.rescan, (dialog, which) -> {
            if (!ApiKey.isSaved(this)) {
                setSettingsOpen(true);
                toast(getString(R.string.need_key));
                return;
            }
            try {
                DownloadService.enqueue(this, report.hash, entry.path,
                        unknown ? History.Manual.REFRESH : History.Manual.RESCAN);
                toast(getString(R.string.queued));
            } catch (IllegalStateException | SecurityException exception) {
                toast(getString(R.string.failed));
            }
        });
        AlertDialog dialog = builder.show();
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setAllCaps(false);
        dialog.getButton(AlertDialog.BUTTON_NEGATIVE).setAllCaps(false);
        dialog.getButton(AlertDialog.BUTTON_NEUTRAL).setAllCaps(false);
    }

    private void openUrl(String url) {
        try {
            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
        } catch (ActivityNotFoundException exception) {
            toast(getString(R.string.no_browser));
        }
    }

    private void toast(String message) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show();
    }

    private LinearLayout column() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        return layout;
    }

    private LinearLayout row() {
        LinearLayout layout = new LinearLayout(this);
        layout.setGravity(Gravity.CENTER_VERTICAL);
        return layout;
    }

    private LinearLayout panel(int padding) {
        LinearLayout card = column();
        int inset = dp(padding);
        card.setPadding(inset, inset, inset, inset);
        card.setBackground(shape(PANEL, 16, HAIRLINE));
        return card;
    }

    private TextView label(String text, int size, int color, Typeface weight) {
        TextView label = new TextView(this);
        label.setText(text);
        label.setTextColor(color);
        label.setTextSize(size);
        label.setTypeface(weight);
        label.setFontFeatureSettings("tnum");
        return label;
    }

    private Button button(String text, boolean primary, View.OnClickListener listener) {
        Button button = new Button(this);
        button.setAllCaps(false);
        button.setText(text);
        button.setTextSize(14);
        button.setTypeface(MEDIUM);
        button.setMinHeight(dp(48));
        button.setMinimumWidth(0);
        button.setPadding(dp(12), dp(8), dp(12), dp(8));
        button.setStateListAnimator(null);
        styleButton(button, primary, false);
        button.setOnClickListener(listener);
        return button;
    }

    private void styleButton(Button button, boolean primary, boolean quiet) {
        button.setTextColor(primary ? BACKGROUND : quiet ? ACCENT : TEXT);
        int fill = primary ? TEXT : quiet ? PANEL : RAISED;
        button.setBackground(ripple(fill, 8, primary || quiet ? 0 : HAIRLINE));
    }

    private void clickSurface(View target, int fill, int radius, View.OnClickListener listener) {
        target.setBackground(ripple(fill, radius, 0));
        target.setFocusable(true);
        target.setOnClickListener(listener);
    }

    private RippleDrawable ripple(int fill, int radius, int stroke) {
        int ink = fill == TEXT ? 0x25141818 : 0x25f0f4f1;
        return new RippleDrawable(ColorStateList.valueOf(ink), shape(fill, radius, stroke), null);
    }

    private GradientDrawable shape(int color, int radius, int stroke) {
        GradientDrawable background = new GradientDrawable();
        background.setColor(color);
        background.setCornerRadius(dp(radius));
        if (stroke != 0) {
            background.setStroke(1, stroke);
        }
        return background;
    }

    private ImageView icon(LinearLayout row, int resource, int color, int size, int gap) {
        ImageView icon = new ImageView(this);
        icon.setImageResource(resource);
        icon.setImageTintList(ColorStateList.valueOf(color));
        icon.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        LinearLayout.LayoutParams position = new LinearLayout.LayoutParams(dp(size), dp(size));
        position.setMarginStart(dp(gap));
        row.addView(icon, position);
        return icon;
    }

    private void rule(LinearLayout parent, int gap) {
        View rule = new View(this);
        rule.setBackgroundColor(HAIRLINE);
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 1);
        params.topMargin = dp(gap);
        parent.addView(rule, params);
    }

    private void add(LinearLayout parent, View child, int topMargin) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        params.topMargin = dp(topMargin);
        parent.addView(child, params);
    }

    private void wide(LinearLayout parent, View child, int gap) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1);
        params.setMarginStart(dp(gap));
        parent.addView(child, params);
    }

    private int dp(int units) {
        return Math.round(units * getResources().getDisplayMetrics().density);
    }

    private final class ScanMark extends View {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private final Path document = new Path();
        private boolean active;

        ScanMark() {
            super(MainActivity.this);
            setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            setBackground(shape(BACKGROUND, 12, HAIRLINE));
            document.moveTo(20, 13);
            document.lineTo(45, 13);
            document.lineTo(57, 25);
            document.lineTo(57, 63);
            document.lineTo(20, 63);
            document.close();
            document.moveTo(45, 13);
            document.lineTo(45, 25);
            document.lineTo(57, 25);
        }

        @Override protected void onDraw(Canvas canvas) {
            super.onDraw(canvas);
            canvas.save();
            canvas.scale(getWidth() / 76f, getHeight() / 76f);
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeWidth(1.25f);
            paint.setStrokeJoin(Paint.Join.ROUND);
            paint.setColor(MUTED);
            canvas.drawPath(document, paint);
            paint.setColor(0xff56635d);
            canvas.drawLine(27, 32, 49, 32, paint);
            canvas.drawLine(27, 38, 42, 38, paint);
            canvas.drawLine(27, 53, 46, 53, paint);
            paint.setColor(active ? ACCENT : MUTED);
            canvas.drawLine(10, 45, 66, 45, paint);
            canvas.drawLine(10, 42, 10, 48, paint);
            canvas.drawLine(66, 42, 66, 48, paint);
            canvas.restore();
        }
    }
}
