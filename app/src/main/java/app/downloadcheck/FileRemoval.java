package app.downloadcheck;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.channels.Channels;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.SecureDirectoryStream;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Objects;
import java.util.Set;
import java.util.function.BooleanSupplier;

final class FileRemoval {
    static final class FileChanged extends IOException {}

    static void delete(File root, History.DeleteTarget target, BooleanSupplier stillCurrent) throws IOException {
        Path relative = new File(target.path).toPath();
        if (relative.isAbsolute() || !relative.normalize().equals(relative) || relative.startsWith("..")) {
            throw new FileChanged();
        }

        try (DirectoryStream<Path> directory = Files.newDirectoryStream(root.toPath())) {
            if (directory instanceof SecureDirectoryStream) {
                deleteRelative((SecureDirectoryStream<Path>) directory, relative, target, stillCurrent);
                return;
            }
        }

        File file = new File(root, target.path);
        Path path = file.toPath();
        if (!file.equals(file.getCanonicalFile())) {
            throw new FileChanged();
        }
        BasicFileAttributes before = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        verifyStamp(before, target);
        try (InputStream input = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS)) {
            verifyHash(input, target);
        }
        if (!file.equals(file.getCanonicalFile())) {
            throw new FileChanged();
        }
        BasicFileAttributes after = Files.readAttributes(path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        verifyCurrent(before, after, target, stillCurrent);
        Files.delete(path);
    }

    private static void deleteRelative(SecureDirectoryStream<Path> root, Path relative, History.DeleteTarget target,
                                       BooleanSupplier stillCurrent) throws IOException {
        SecureDirectoryStream<Path> parent = root;
        try {
            for (int i = 0; i < relative.getNameCount() - 1; i++) {
                SecureDirectoryStream<Path> previous = parent;
                parent = previous.newDirectoryStream(relative.getName(i), LinkOption.NOFOLLOW_LINKS);
                if (previous != root) {
                    previous.close();
                }
            }
            Path name = relative.getFileName();
            BasicFileAttributeView attributes = parent.getFileAttributeView(
                    name, BasicFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
            BasicFileAttributes before = attributes.readAttributes();
            verifyStamp(before, target);
            try (InputStream input = Channels.newInputStream(parent.newByteChannel(name,
                    Set.<OpenOption>of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)))) {
                verifyHash(input, target);
            }
            verifyCurrent(before, attributes.readAttributes(), target, stillCurrent);
            parent.deleteFile(name);
        } finally {
            if (parent != root) {
                parent.close();
            }
        }
    }

    private static void verifyStamp(BasicFileAttributes attributes, History.DeleteTarget target) throws FileChanged {
        if (!attributes.isRegularFile() || attributes.size() != target.stamp.size
                || attributes.lastModifiedTime().toMillis() != target.stamp.modified) {
            throw new FileChanged();
        }
    }

    private static void verifyHash(InputStream input, History.DeleteTarget target) throws IOException {
        if (!target.hash.equals(VirusTotal.sha256(input))) {
            throw new FileChanged();
        }
    }

    private static void verifyCurrent(BasicFileAttributes before, BasicFileAttributes after,
                                      History.DeleteTarget target, BooleanSupplier stillCurrent) throws FileChanged {
        verifyStamp(after, target);
        if (!Objects.equals(before.fileKey(), after.fileKey()) || !stillCurrent.getAsBoolean()) {
            throw new FileChanged();
        }
    }
}
