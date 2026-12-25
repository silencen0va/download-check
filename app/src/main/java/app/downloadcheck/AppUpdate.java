package app.downloadcheck;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.nio.file.Files;
import java.util.Arrays;

import javax.net.ssl.HttpsURLConnection;

final class AppUpdate {
    private static final String REPOSITORY = "silencen0va/download-check";
    private static final String LATEST = "https://api.github.com/repos/" + REPOSITORY + "/releases/latest";
    private static final String APK = "DownloadCheck.apk";
    private static final int MAX_BYTES = 32 * 1024 * 1024;

    final String version;
    private final String url;
    private final int size;
    private final String digest;

    private AppUpdate(String version, String url, int size, String digest) {
        this.version = version;
        this.url = url;
        this.size = size;
        this.digest = digest;
    }

    static PackageInfo installed(Context context) {
        try {
            return context.getPackageManager().getPackageInfo(context.getPackageName(),
                    PackageManager.GET_SIGNING_CERTIFICATES);
        } catch (PackageManager.NameNotFoundException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    static AppUpdate latest(String current) throws IOException, JSONException {
        ByteArrayOutputStream response = new ByteArrayOutputStream();
        download(LATEST, response, 1024 * 1024);
        JSONObject release = new JSONObject(response.toString("UTF-8"));
        String tag = release.getString("tag_name");
        if (!tag.matches("v?[0-9]{1,9}(\\.[0-9]{1,9}){2}") || release.optBoolean("draft")
                || release.optBoolean("prerelease")) {
            throw new JSONException("Unexpected release");
        }
        String version = tag.replaceFirst("^v", "");
        String[] local = current.split("\\.");
        String[] remote = version.split("\\.");
        int difference = 0;
        for (int i = 0; i < 3 && difference == 0; i++) {
            difference = Integer.compare(Integer.parseInt(remote[i]), Integer.parseInt(local[i]));
        }
        if (difference <= 0) {
            return null;
        }
        JSONArray assets = release.getJSONArray("assets");
        String url = "https://github.com/" + REPOSITORY + "/releases/download/" + tag + "/" + APK;
        for (int i = 0; i < assets.length(); i++) {
            JSONObject asset = assets.getJSONObject(i);
            if (APK.equals(asset.optString("name")) && url.equals(asset.optString("browser_download_url"))) {
                long size = asset.getLong("size");
                String digest = asset.getString("digest");
                if (size > 0 && size <= MAX_BYTES && digest.matches("sha256:[a-f0-9]{64}")) {
                    return new AppUpdate(version, url, (int) size, digest);
                }
            }
        }
        throw new JSONException("Missing release APK");
    }

    void install(Context context) throws IOException {
        File apk = File.createTempFile("release-", ".apk", context.getCacheDir());
        try {
            try (OutputStream output = Files.newOutputStream(apk.toPath())) {
                download(url, output, size);
            }
            try (InputStream input = Files.newInputStream(apk.toPath())) {
                if (apk.length() != size || !digest.equals("sha256:" + VirusTotal.sha256(input))) {
                    throw new SecurityException("Unexpected APK digest");
                }
            }
            PackageInfo current = installed(context);
            PackageInfo next = context.getPackageManager().getPackageArchiveInfo(apk.getPath(),
                    PackageManager.GET_SIGNING_CERTIFICATES);
            if (next == null || !current.packageName.equals(next.packageName)
                    || !version.equals(next.versionName) || next.getLongVersionCode() <= current.getLongVersionCode()
                    || next.signingInfo == null || current.signingInfo == null
                    || !Arrays.equals(current.signingInfo.getApkContentsSigners(), next.signingInfo.getApkContentsSigners())) {
                throw new SecurityException("Unexpected package, version or signer");
            }
            if (!Thread.currentThread().isInterrupted()) {
                InstallResult.install(context, apk);
            }
        } finally {
            apk.delete();
        }
    }

    private static void download(String url, OutputStream output, int limit) throws IOException {
        HttpsURLConnection connection = (HttpsURLConnection) new URL(url).openConnection();
        connection.setRequestProperty("User-Agent", "DownloadCheck-Android");
        connection.setConnectTimeout(15000);
        connection.setReadTimeout(30000);
        connection.setUseCaches(false);
        try {
            if (connection.getResponseCode() != 200) {
                throw new IOException("GitHub request failed");
            }
            try (InputStream input = connection.getInputStream()) {
                byte[] buffer = new byte[16384];
                int count;
                while ((count = input.read(buffer)) != -1) {
                    if (Thread.currentThread().isInterrupted() || count > limit) {
                        throw new IOException("Download stopped");
                    }
                    output.write(buffer, 0, count);
                    limit -= count;
                }
            }
        } finally {
            connection.disconnect();
        }
    }
}
