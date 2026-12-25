package app.downloadcheck;

import java.io.File;
import java.io.IOException;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

final class UploadPackage {
    private static final Set<String> EXTENSIONS = Set.of(".apk", ".apks", ".apkm", ".xapk");

    static String extension(String name) {
        int dot = name.lastIndexOf('.');
        String extension = dot < 0 ? "" : name.substring(dot).toLowerCase(Locale.ROOT);
        return EXTENSIONS.contains(extension) ? extension : "";
    }

    static int priority(String name) {
        return extension(name).isEmpty() ? 1 : 0;
    }

    static boolean isPackage(File file, String extension) {
        if (!EXTENSIONS.contains(extension)) {
            return false;
        }
        try (ZipFile zip = new ZipFile(file)) {
            if (".apk".equals(extension)) {
                ZipEntry manifest = zip.getEntry("AndroidManifest.xml");
                return manifest != null && !manifest.isDirectory() && manifest.getSize() > 0;
            }
            return zip.stream().anyMatch(entry -> !entry.isDirectory() && entry.getSize() > 0
                    && ".apk".equals(extension(entry.getName())));
        } catch (IOException | IllegalArgumentException exception) {
            return false;
        }
    }
}
