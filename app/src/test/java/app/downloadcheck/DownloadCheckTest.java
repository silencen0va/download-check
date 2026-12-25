package app.downloadcheck;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.cert.Certificate;
import java.util.Set;

import javax.net.ssl.HttpsURLConnection;

import static org.junit.Assert.*;

public class DownloadCheckTest {
    @Rule public TemporaryFolder files = new TemporaryFolder();

    private static String attributes(String data) {
        return "{\"data\":{\"attributes\":{" + data + "}}}";
    }

    @Test public void reportUsesAnalysisDateAndOnlyFlaggingEngines() throws IOException {
        VirusTotal.Report report = VirusTotal.parseReport("hash", attributes(
                "\"last_analysis_date\":1700000000,"
                + "\"last_analysis_stats\":{\"malicious\":1,\"suspicious\":1,\"undetected\":59,"
                + "\"harmless\":1,\"timeout\":4},\"last_analysis_results\":{"
                + "\"Safe\":{\"category\":\"undetected\"},"
                + "\"Beta\":{\"category\":\"suspicious\"},"
                + "\"A\":{\"category\":\"malicious\",\"engine_name\":\"Alpha\"}}"));
        assertEquals("Alpha, Beta", report.engines);
        assertEquals(1700000000000L, report.analyzedAt);
        assertEquals(62, report.evaluated);
        assertTrue(report.hasDetections());
        assertFalse(report.highRisk());
    }

    @Test public void completedAnalysisUsesAnalysisFields() throws IOException {
        VirusTotal.Report report = VirusTotal.parseAnalysis("hash", attributes(
                "\"status\":\"completed\",\"date\":123,\"stats\":{\"malicious\":3},"
                + "\"results\":{\"Engine\":{\"category\":\"malicious\"}}"));
        assertTrue(report.highRisk());
        assertEquals("Engine", report.engines);
        assertEquals(123000L, report.analyzedAt);
    }

    @Test public void noResultsAreNotCleanReports() throws IOException {
        assertEquals("no_results", VirusTotal.parseReport("hash", attributes("")).verdict);
        assertEquals("in_progress", VirusTotal.parseAnalysis("hash", attributes("\"status\":\"queued\"")).verdict);
        assertThrows(IOException.class, () -> VirusTotal.parseReport("hash", "broken"));
        VirusTotal.Report clean = VirusTotal.parseReport("hash", attributes("\"last_analysis_stats\":{\"undetected\":17}"));
        assertEquals("report", clean.verdict);
        assertFalse(clean.hasDetections());
        assertEquals(0, clean.analyzedAt);
    }

    @Test public void siteExceptionsMatchWholeDomainsOnly() {
        Set<String> domains = Set.of(SiteExceptions.fromInput("https://PinImg.COM./photo"));
        assertTrue(SiteExceptions.matches("pinimg.com", domains));
        assertTrue(SiteExceptions.matches("i.pinimg.com", domains));
        assertFalse(SiteExceptions.matches("notpinimg.com", domains));
        assertFalse(SiteExceptions.matches("pinimg.com.example.org", domains));
        assertEquals("", SiteExceptions.fromInput("https://user@example.org"));
        assertEquals("", SiteExceptions.host("file:///example.org"));
    }

    @Test public void formatsCheckImageHeadersAndNormalizeAliases() throws IOException {
        assertEquals("jpeg", FileFormatExceptions.fromInput(" .JPG "));
        assertEquals("", FileFormatExceptions.fromInput("jpg.exe"));
        File file = files.newFile("photo.jpg");
        Files.write(file.toPath(), new byte[]{0x50, 0x4b, 3, 4});
        assertEquals("", FileFormatExceptions.match(file, DownloadDirectory.stamp(file), Set.of("jpeg")));
        Files.write(file.toPath(), new byte[]{-1, -40, -1, -32});
        assertEquals("jpeg", FileFormatExceptions.match(file, DownloadDirectory.stamp(file), Set.of("jpeg")));
        assertEquals("", FileFormatExceptions.match(file, DownloadDirectory.stamp(file), Set.of("png")));
    }

    @Test public void androidPackagesHavePriorityOverImages() {
        assertTrue(UploadPackage.priority("game.APK") < UploadPackage.priority("image.png"));
        assertEquals(UploadPackage.priority("game.xapk"), UploadPackage.priority("game.apk"));
        assertEquals(UploadPackage.priority("game.apk.png"), UploadPackage.priority("photo.jpeg"));
    }

    @Test public void aWriteFailureCanBeRetried() throws IOException {
        File apk = files.newFile("example.apk");
        Files.write(apk.toPath(), new byte[4096]);
        Connection broken = new Connection() {
            @Override public OutputStream getOutputStream() {
                return new OutputStream() {
                    int written;

                    @Override public void write(int value) throws IOException {
                        if (++written == 512) {
                            throw new IOException("Disconnected");
                        }
                    }
                };
            }
        };
        VirusTotal.NotSent failure = assertThrows(VirusTotal.NotSent.class,
                () -> VirusTotal.upload(apk, ".apk", broken, () -> true));
        assertEquals("Disconnected", failure.getCause().getMessage());
        assertEquals("analysis123", VirusTotal.upload(apk, ".apk", new Connection(), () -> true));
    }

    @Test public void responseFailureIsNotAWriteFailure() throws Exception {
        File apk = files.newFile("example.apk");
        Connection broken = new Connection() {
            @Override public int getResponseCode() throws IOException {
                throw new IOException("Response lost");
            }
        };
        IOException failure = assertThrows(IOException.class, () -> VirusTotal.upload(apk, ".apk", broken, () -> true));
        assertFalse(failure instanceof VirusTotal.NotSent);
    }

    private static class Connection extends HttpsURLConnection {
        Connection() throws IOException {
            super(new URL("https://example.invalid/"));
        }

        @Override public void connect() {}
        @Override public void disconnect() {}
        @Override public boolean usingProxy() { return false; }
        @Override public String getCipherSuite() { return null; }
        @Override public Certificate[] getLocalCertificates() { return null; }
        @Override public Certificate[] getServerCertificates() { return null; }
        @Override public OutputStream getOutputStream() { return new ByteArrayOutputStream(); }
        @Override public int getResponseCode() throws IOException { return 200; }

        @Override public InputStream getInputStream() {
            String response = "{\"data\":{\"id\":\"analysis123\"}}";
            return new ByteArrayInputStream(response.getBytes(StandardCharsets.UTF_8));
        }
    }
}
