package app.downloadcheck;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

final class DownloadDirectory {
    static final class Stamp {
        final long size;
        final long modified;

        Stamp(long size, long modified) {
            this.size = size;
            this.modified = modified;
        }

        boolean matches(Stamp other) {
            return other != null && size == other.size && modified == other.modified;
        }
    }

    final List<File> directories = new ArrayList<>();
    final Map<String, Stamp> files = new HashMap<>();
    boolean complete = true;

    static DownloadDirectory read(File root) {
        DownloadDirectory snapshot = new DownloadDirectory();
        ArrayDeque<File> remaining = new ArrayDeque<>();
        remaining.add(root);
        String prefix = root.getAbsolutePath() + File.separator;
        while (!remaining.isEmpty()) {
            File directory = remaining.removeFirst();
            File[] children = directory.listFiles();
            if (children == null) {
                snapshot.complete = false;
                continue;
            }
            snapshot.directories.add(directory);
            for (File child : children) {
                if (child.getName().startsWith(".") || Files.isSymbolicLink(child.toPath())) {
                    continue;
                }
                if (child.isDirectory()) {
                    remaining.add(child);
                } else if (isDownloadName(child.getName())) {
                    Stamp stamp = stamp(child);
                    if (stamp != null) {
                        snapshot.files.put(child.getAbsolutePath().substring(prefix.length()), stamp);
                    }
                }
            }
        }
        return snapshot;
    }

    static boolean isDownloadName(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        return !lower.startsWith(".") && !lower.endsWith(".crdownload")
                && !lower.endsWith(".part") && !lower.endsWith(".partial")
                && !lower.endsWith(".tmp") && !lower.endsWith(".download");
    }

    static Stamp stamp(File file) {
        try {
            BasicFileAttributes attributes = Files.readAttributes(
                    file.toPath(), BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            return attributes.isRegularFile()
                    ? new Stamp(attributes.size(), attributes.lastModifiedTime().toMillis()) : null;
        } catch (IOException exception) {
            return null;
        }
    }
}
