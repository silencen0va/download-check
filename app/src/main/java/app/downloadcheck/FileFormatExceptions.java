package app.downloadcheck;

import android.content.SharedPreferences;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

final class FileFormatExceptions {
    static final List<String> IMAGE_FORMATS = List.of("png", "jpeg", "gif", "webp");
    private static final String KEY = "skippedFileFormats";

    static Set<String> selected(SharedPreferences settings) {
        return new HashSet<>(settings.getStringSet(KEY, Set.of()));
    }

    static void save(SharedPreferences settings, Set<String> formats) {
        settings.edit().putStringSet(KEY, new HashSet<>(formats)).apply();
    }

    static String fromInput(String input) {
        String extension = input.trim().toLowerCase(Locale.ROOT);
        if (extension.startsWith(".")) {
            extension = extension.substring(1);
        }
        if (!extension.matches("[a-z0-9][a-z0-9_-]{0,15}")) {
            return "";
        }
        return "jpg".equals(extension) || "jpe".equals(extension) ? "jpeg" : extension;
    }

    static String label(String format) {
        switch (format) {
            case "png": return "PNG";
            case "jpeg": return "JPEG";
            case "gif": return "GIF";
            case "webp": return "WebP";
            default: return "." + format;
        }
    }

    static String match(File file, DownloadDirectory.Stamp stamp, Set<String> formats) {
        if (formats.isEmpty()) {
            return "";
        }
        String name = file.getName();
        int dot = name.lastIndexOf('.');
        String format = dot > 0 ? fromInput(name.substring(dot + 1)) : "";
        if (!formats.contains(format) || !stamp.matches(DownloadDirectory.stamp(file))) {
            return "";
        }
        if (!IMAGE_FORMATS.contains(format)) {
            return format;
        }

        byte[] header = new byte[32];
        try (InputStream stream = Files.newInputStream(file.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            int count = 0;
            while (count < header.length) {
                int read = stream.read(header, count, header.length - count);
                if (read <= 0) {
                    break;
                }
                count += read;
            }
            return identifiesImage(format, header, count, stamp.size)
                    && stamp.matches(DownloadDirectory.stamp(file)) ? format : "";
        } catch (IOException exception) {
            return "";
        }
    }

    private static boolean identifiesImage(String format, byte[] header, int count, long size) {
        switch (format) {
            case "png":
                return count >= 16 && size >= 45
                        && bytesAt(header, 0, 137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13)
                        && textAt(header, 12, "IHDR");
            case "jpeg":
                return count >= 4 && bytesAt(header, 0, 255, 216, 255) && header[3] != 0;
            case "gif":
                return count >= 13 && (textAt(header, 0, "GIF87a") || textAt(header, 0, "GIF89a"));
            case "webp":
                return count >= 20 && textAt(header, 0, "RIFF") && textAt(header, 8, "WEBP")
                        && (textAt(header, 12, "VP8 ") || textAt(header, 12, "VP8L") || textAt(header, 12, "VP8X"))
                        && riffSize(header) + 8 == size;
            default:
                return false;
        }
    }

    private static boolean bytesAt(byte[] header, int offset, int... expected) {
        for (int i = 0; i < expected.length; i++) {
            if ((header[offset + i] & 255) != expected[i]) {
                return false;
            }
        }
        return true;
    }

    private static boolean textAt(byte[] header, int offset, String expected) {
        for (int i = 0; i < expected.length(); i++) {
            if (header[offset + i] != expected.charAt(i)) {
                return false;
            }
        }
        return true;
    }

    private static long riffSize(byte[] header) {
        return (header[4] & 255L) | (header[5] & 255L) << 8
                | (header[6] & 255L) << 16 | (header[7] & 255L) << 24;
    }
}
