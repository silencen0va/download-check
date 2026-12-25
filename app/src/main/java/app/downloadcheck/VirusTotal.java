package app.downloadcheck;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Iterator;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.function.BooleanSupplier;

import javax.net.ssl.HttpsURLConnection;

final class VirusTotal {
    private static final String API_URL = "https://www.virustotal.com/api/v3/";
    static final String REPORT_URL = "https://www.virustotal.com/gui/file/";
    static final long MAX_UPLOAD_BYTES = 32_000_000;

    static final int NOT_FOUND = 404;
    static final int BAD_KEY = 401;
    static final int FORBIDDEN = 403;
    static final int RATE_LIMIT = 429;

    static final class NotSent extends IOException {
        NotSent(IOException cause) {
            super(cause);
        }
    }

    static final class ApiError extends IOException {
        final int status;
        final long retryAfterMs;

        ApiError(int status, long retryAfterMs) {
            super("HTTP " + status);
            this.status = status;
            this.retryAfterMs = retryAfterMs;
        }
    }

    static final class Report {
        final String hash;
        final String verdict;
        final int malicious;
        final int suspicious;
        final int evaluated;
        long fetchedAt = System.currentTimeMillis();
        final long analyzedAt;
        final String engines;

        Report(String hash, String verdict, int malicious, int suspicious, int evaluated) {
            this(hash, verdict, malicious, suspicious, evaluated, 0, "");
        }

        Report(String hash, String verdict, int malicious, int suspicious, int evaluated, long analyzedAt,
               String engines) {
            this.analyzedAt = analyzedAt;
            this.engines = engines;
            this.hash = hash;
            this.verdict = verdict;
            this.malicious = malicious;
            this.suspicious = suspicious;
            this.evaluated = evaluated;
        }

        boolean hasDetections() {
            return malicious > 0 || suspicious > 0;
        }

        boolean highRisk() {
            return malicious + suspicious >= 3;
        }
    }

    static Report lookup(String hash, String apiKey) throws IOException {
        HttpsURLConnection connection = connect("files/" + hash, apiKey);
        try {
            int status = connection.getResponseCode();
            if (status == NOT_FOUND) {
                return new Report(hash, "unknown", 0, 0, 0);
            }
            return parseReport(hash, response(connection, status));
        } finally {
            connection.disconnect();
        }
    }

    static String upload(File staged, String extension, String apiKey, BooleanSupplier allowed) throws IOException {
        HttpsURLConnection connection;
        try {
            connection = connect("files", apiKey);
        } catch (IOException exception) {
            throw new NotSent(exception);
        }
        return upload(staged, extension, connection, allowed);
    }

    static String upload(File staged, String extension, HttpsURLConnection connection, BooleanSupplier allowed)
            throws IOException {
        String boundary = UUID.randomUUID().toString();
        byte[] prefix = ("--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; "
                + "filename=\"download" + extension + "\"\r\nContent-Type: application/octet-stream\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII);
        byte[] suffix = ("\r\n--" + boundary + "--\r\n").getBytes(StandardCharsets.US_ASCII);
        try {
            try {
                connection.setRequestMethod("POST");
                connection.setDoOutput(true);
                connection.setFixedLengthStreamingMode(prefix.length + staged.length() + suffix.length);
                connection.setRequestProperty("Content-Type", "multipart/form-data; boundary=" + boundary);
                try (InputStream source = new FileInputStream(staged); OutputStream request = connection.getOutputStream()) {
                    request.write(prefix);
                    byte[] buffer = new byte[64 * 1024];
                    int count;
                    while ((count = source.read(buffer)) != -1) {
                        if (!allowed.getAsBoolean()) {
                            throw new IOException("Upload cancelled");
                        }
                        request.write(buffer, 0, count);
                    }
                    request.write(suffix);
                }
            } catch (IOException exception) {
                throw new NotSent(exception);
            }
            return analysisId(connection);
        } finally {
            connection.disconnect();
        }
    }

    static String rescan(String hash, String apiKey) throws IOException {
        HttpsURLConnection connection = connect("files/" + hash + "/analyse", apiKey);
        try {
            connection.setRequestMethod("POST");
            connection.setDoOutput(true);
            connection.setFixedLengthStreamingMode(0);
            connection.getOutputStream().close();
            return analysisId(connection);
        } finally {
            connection.disconnect();
        }
    }

    private static String analysisId(HttpsURLConnection connection) throws IOException {
        String result = response(connection, connection.getResponseCode());
        try {
            String id = new JSONObject(result).getJSONObject("data").getString("id");
            if (!id.matches("[A-Za-z0-9_+=-]{1,512}")) {
                throw new IOException("Invalid analysis ID");
            }
            return id;
        } catch (JSONException exception) {
            throw new IOException("VirusTotal did not return an analysis ID", exception);
        }
    }

    static Report getAnalysis(String hash, String analysisId, String apiKey) throws IOException {
        HttpsURLConnection connection = connect("analyses/" + analysisId, apiKey);
        try {
            return parseAnalysis(hash, response(connection, connection.getResponseCode()));
        } finally {
            connection.disconnect();
        }
    }

    private static HttpsURLConnection connect(String path, String apiKey) throws IOException {
        HttpsURLConnection connection = (HttpsURLConnection) new URL(API_URL + path).openConnection();
        connection.setInstanceFollowRedirects(false);
        connection.setConnectTimeout(10_000);
        connection.setReadTimeout(10_000);
        connection.setRequestProperty("x-apikey", apiKey);
        connection.setRequestProperty("Accept", "application/json");
        return connection;
    }

    private static String response(HttpsURLConnection connection, int status) throws IOException {
        if (status != 200) {
            long retryAfterMs = 0;
            try {
                long seconds = Long.parseLong(connection.getHeaderField("Retry-After"));
                retryAfterMs = Math.max(0, Math.min(seconds, 86_400)) * 1_000;
            } catch (NumberFormatException ignored) {
            }
            throw new ApiError(status, retryAfterMs);
        }
        try (InputStream stream = connection.getInputStream()) {
            return readResponse(stream);
        }
    }

    static Report parseReport(String hash, String json) throws IOException {
        try {
            JSONObject attributes = new JSONObject(json).getJSONObject("data").getJSONObject("attributes");
            return fromStats(hash, attributes, "last_analysis_");
        } catch (JSONException exception) {
            throw new IOException("Invalid VirusTotal response", exception);
        }
    }

    static Report parseAnalysis(String hash, String json) throws IOException {
        try {
            JSONObject attributes = new JSONObject(json).getJSONObject("data").getJSONObject("attributes");
            return "completed".equals(attributes.getString("status"))
                    ? fromStats(hash, attributes, "")
                    : new Report(hash, "in_progress", 0, 0, 0);
        } catch (JSONException exception) {
            throw new IOException("Invalid VirusTotal analysis response", exception);
        }
    }

    private static Report fromStats(String hash, JSONObject attributes, String prefix) {
        JSONObject stats = attributes.optJSONObject(prefix + "stats");
        JSONObject results = attributes.optJSONObject(prefix + "results");
        long seconds = attributes.optLong(prefix + "date");
        long date = seconds > 0 && seconds <= Long.MAX_VALUE / 1000 ? seconds * 1000 : 0;
        Set<String> engines = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        if (results != null) {
            Iterator<String> keys = results.keys();
            while (keys.hasNext()) {
                String key = keys.next();
                JSONObject engine = results.optJSONObject(key);
                if (engine == null) {
                    continue;
                }
                String category = engine.optString("category");
                if ("malicious".equals(category) || "suspicious".equals(category)) {
                    engines.add(engine.optString("engine_name", key));
                }
            }
        }
        int malicious = stats == null ? 0 : stats.optInt("malicious");
        int suspicious = stats == null ? 0 : stats.optInt("suspicious");
        int evaluated = stats == null ? 0 : malicious + suspicious
                + stats.optInt("harmless") + stats.optInt("undetected");
        return new Report(hash, evaluated > 0 ? "report" : "no_results", malicious, suspicious, evaluated,
                date, String.join(", ", engines));
    }

    static String sha256(InputStream stream) throws IOException {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(exception);
        }
        byte[] buffer = new byte[64 * 1024];
        int count;
        while ((count = stream.read(buffer)) != -1) {
            if (Thread.currentThread().isInterrupted()) {
                throw new IOException("File check stopped");
            }
            digest.update(buffer, 0, count);
        }
        StringBuilder hex = new StringBuilder(64);
        for (byte value : digest.digest()) {
            hex.append(Character.forDigit((value & 0xff) >>> 4, 16));
            hex.append(Character.forDigit(value & 0xf, 16));
        }
        return hex.toString();
    }

    private static String readResponse(InputStream stream) throws IOException {
        ByteArrayOutputStream result = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int count;
        while ((count = stream.read(buffer)) != -1) {
            if (result.size() + count > 4 * 1024 * 1024) {
                throw new IOException("VirusTotal response is too large");
            }
            result.write(buffer, 0, count);
        }
        return result.toString(StandardCharsets.UTF_8.name());
    }
}
