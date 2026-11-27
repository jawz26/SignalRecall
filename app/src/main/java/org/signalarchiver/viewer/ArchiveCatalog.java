package org.signalarchiver.viewer;

import org.signalarchiver.viewer.store.Vault;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;

/**
 * Catalog of archive vault folders kept inside the app's private no-backup
 * directory.
 *
 * <p>Two historical locations are preserved exactly where they are:
 * {@code root/archive} (display name "My archive") and
 * {@code root/archive-recovered} (display name "Recovery archive"). Every
 * additional vault lives in an opaque folder, {@code root/archives/<uuid>},
 * so a user supplied display label never appears in a filesystem path. The
 * label is stored as one small UTF-8 file inside the opaque folder.</p>
 *
 * <p>{@link #list()} performs only bounded metadata reads on private app
 * storage and is safe to call from the UI thread. A folder that was reserved
 * but not yet turned into a vault ({@code Vault.create}) is never listed.
 * Catalog entries never follow symbolic links.</p>
 */
public final class ArchiveCatalog {

    /**
     * One catalog entry. {@code folder} is always a real directory below the
     * configured root; {@code name} is display text only and is never used to
     * build a path.
     */
    public record Entry(File folder, String name, boolean existing) {

        public Entry {
            if (folder == null) {
                throw new NullPointerException("folder");
            }
            if (name == null) {
                throw new NullPointerException("name");
            }
        }

        /**
         * Deliberately omits {@code name}: display labels are user data and
         * must not leak into incidental logs.
         */
        @Override
        public String toString() {
            return "Entry{folder=" + folder + ", existing=" + existing + '}';
        }
    }

    private static final String LEGACY_NAME = "My archive";
    private static final String RECOVERY_NAME = "Recovery archive";
    private static final String DEFAULT_NAME = LEGACY_NAME;
    private static final String FALLBACK_NAME = "Archive";

    private static final String LEGACY_DIR_NAME = "archive";
    private static final String RECOVERY_DIR_NAME = "archive-recovered";
    private static final String ARCHIVES_DIR_NAME = "archives";
    private static final String PENDING_DELETIONS_DIR_NAME = "pending-archive-deletions";

    private static final String LABEL_FILE_NAME = "label";
    private static final int MAX_NAME_CODE_POINTS = 60;
    private static final int MAX_LABEL_BYTES = 256;
    private static final int MAX_LABEL_INPUT_CHARS = 1024;
    private static final int MAX_FOLDER_ATTEMPTS = 8;

    private final File legacyFolder;
    private final File recoveryFolder;
    private final File archivesFolder;
    private final File pendingDeletions;

    public ArchiveCatalog(File root) {
        if (root == null) {
            throw new NullPointerException("root");
        }
        File canonicalRoot = canonicalOrAbsolute(root);
        this.legacyFolder = new File(canonicalRoot, LEGACY_DIR_NAME);
        this.recoveryFolder = new File(canonicalRoot, RECOVERY_DIR_NAME);
        this.archivesFolder = new File(canonicalRoot, ARCHIVES_DIR_NAME);
        this.pendingDeletions = new File(canonicalRoot, PENDING_DELETIONS_DIR_NAME);
    }

    /**
     * Snapshot of the vaults that currently hold data. Historical vaults come
     * first in a stable order, followed by opaque vaults sorted by UUID.
     * Reserved-but-not-created folders are filtered out via
     * {@link Vault#exists(File)}.
     */
    public List<Entry> list() {
        List<Entry> entries = new ArrayList<>();

        addExistingVault(entries, legacyFolder, LEGACY_NAME);
        addExistingVault(entries, recoveryFolder, RECOVERY_NAME);

        if (isPlainPath(archivesFolder) && archivesFolder.isDirectory()) {
            File[] children;
            try {
                children = archivesFolder.listFiles();
            } catch (RuntimeException e) {
                children = null;
            }
            if (children != null && children.length > 0) {
                List<File> candidates = new ArrayList<>(children.length);
                for (File child : children) {
                    if (child != null && isOpaqueUuid(child.getName())) {
                        candidates.add(child);
                    }
                }
                candidates.sort((left, right) -> left.getName().compareTo(right.getName()));

                for (File candidate : candidates) {
                    // Reject symbolic links and anything that resolves elsewhere
                    // before stat-ing through it.
                    if (!isPlainPath(candidate)) {
                        continue;
                    }
                    if (!candidate.isDirectory()) {
                        continue;
                    }
                    // Never expose a reservation until Vault.create has run.
                    if (!vaultExists(candidate)) {
                        continue;
                    }
                    entries.add(new Entry(candidate, readDisplayName(candidate), true));
                }
            }
        }

        return Collections.unmodifiableList(entries);
    }

    /**
     * Allocates a fresh opaque folder under {@code root/archives} and writes
     * the requested display label into it. Call this on an IO thread before
     * {@code Vault.create(folder)}; until that create succeeds the reservation
     * stays invisible to {@link #list()}. A blank or missing label becomes
     * "My archive"; labels are sanitized and capped at 60 characters. The
     * label is never part of the folder name.
     */
    public Entry reserve(String requestedLabel) throws IOException {
        ensureArchivesFolder();
        String label = normalizeLabel(requestedLabel);
        File folder = createOpaqueFolder();
        writeLabel(folder, label);
        return new Entry(folder, label, false);
    }

    /** Replace only the display label of a current catalog entry. */
    public void rename(Entry entry, String requestedLabel) throws IOException {
        String label = sanitizeLabel(requestedLabel);
        if (label.isEmpty() || !entry.existing()
                || list().stream().noneMatch(current -> current.folder().equals(entry.folder()))) {
            throw new IOException("Archive label or location is unavailable");
        }
        Path folder = entry.folder().toPath();
        Path temporary = Files.createTempFile(folder, ".rename-", ".tmp");
        try {
            try (FileOutputStream output = new FileOutputStream(temporary.toFile())) {
                output.write(label.getBytes(StandardCharsets.UTF_8));
                output.getFD().sync();
            }
            Files.move(temporary, folder.resolve(LABEL_FILE_NAME),
                    StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    public enum Deletion { DELETED, CLEANUP_PENDING }

    /** Retire only a confirmed catalog entry. The caller serializes this with vault access. */
    public Deletion delete(Entry entry) throws IOException {
        File folder = entry.folder();
        boolean catalogFolder = folder.equals(legacyFolder) || folder.equals(recoveryFolder)
                || (archivesFolder.equals(folder.getParentFile()) && isOpaqueUuid(folder.getName()));
        if (!entry.existing() || !catalogFolder || !isPlainDirectory(folder) || !vaultExists(folder)) {
            throw new IOException("Archive is unavailable for deletion");
        }
        Path pending = pendingDeletions.toPath();
        if (!Files.exists(pending, LinkOption.NOFOLLOW_LINKS)) Files.createDirectory(pending);
        if (!isPlainDirectory(pendingDeletions)) throw new IOException("Archive cleanup folder is unavailable");

        // Reserve the destination before moving. A failure leaves the visible vault intact.
        Path retired = Files.createDirectory(pending.resolve(UUID.randomUUID().toString()));
        try {
            Files.move(folder.toPath(), retired.resolve("vault"), StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException moveFailure) {
            // A failed move leaves an empty reservation for a later cleanup.
            cleanRetired(retired);
            throw moveFailure;
        }
        return cleanRetired(retired) ? Deletion.DELETED : Deletion.CLEANUP_PENDING;
    }

    /** Finish cleanup of previously confirmed deletions, on the same IO worker as delete. */
    public void cleanPendingDeletions() {
        if (!isPlainDirectory(pendingDeletions)) return;
        try (var entries = Files.newDirectoryStream(pendingDeletions.toPath())) {
            for (Path entry : entries) {
                if (isOpaqueUuid(entry.getFileName().toString()) && isPlainDirectory(entry.toFile())) {
                    cleanRetired(entry);
                }
            }
        } catch (IOException | java.nio.file.DirectoryIteratorException ignored) {
            // Retry on a later launch if private storage is temporarily unavailable.
        }
    }

    private static boolean isPlainDirectory(File folder) {
        return isPlainPath(folder) && Files.isDirectory(folder.toPath(), LinkOption.NOFOLLOW_LINKS);
    }

    private static boolean cleanRetired(Path retired) {
        try {
            // Only the retired vault payload belongs to this deletion. The visitor does not follow links.
            Path payload = retired.resolve("vault");
            if (Files.exists(payload, LinkOption.NOFOLLOW_LINKS)) {
                Files.walkFileTree(payload, new SimpleFileVisitor<Path>() {
                    @Override public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) throws IOException {
                        Files.delete(file);
                        return FileVisitResult.CONTINUE;
                    }

                    @Override public FileVisitResult postVisitDirectory(Path dir, IOException failure) throws IOException {
                        if (failure != null) throw failure;
                        Files.delete(dir);
                        return FileVisitResult.CONTINUE;
                    }
                });
            }
            Files.deleteIfExists(retired);
            return true;
        } catch (IOException ignored) {
            return false;
        }
    }

    private static void addExistingVault(List<Entry> entries, File folder, String name) {
        if (!isPlainPath(folder)) {
            return;
        }
        if (!vaultExists(folder)) {
            return;
        }
        String saved = readLabel(folder);
        entries.add(new Entry(folder, saved == null ? name : saved, true));
    }

    private static boolean vaultExists(File folder) {
        try {
            return Vault.exists(folder);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private void ensureArchivesFolder() throws IOException {
        if (!isPlainPath(archivesFolder)) {
            throw new IOException("archives directory is a symbolic link");
        }
        if (archivesFolder.isDirectory()) {
            return;
        }
        if (archivesFolder.exists()) {
            throw new IOException("archives path is not a directory");
        }
        if (!archivesFolder.mkdirs() && !archivesFolder.isDirectory()) {
            throw new IOException("could not create archives directory");
        }
        if (!isPlainPath(archivesFolder)) {
            throw new IOException("archives directory is a symbolic link");
        }
    }

    private File createOpaqueFolder() throws IOException {
        for (int attempt = 0; attempt < MAX_FOLDER_ATTEMPTS; attempt++) {
            File folder = new File(archivesFolder, UUID.randomUUID().toString());
            if (!isPlainPath(folder)) {
                continue;
            }
            if (folder.mkdir()) {
                return folder;
            }
            if (folder.exists()) {
                // UUID collision, pick another opaque name.
                continue;
            }
            if (!archivesFolder.isDirectory()) {
                throw new IOException("archives directory is unavailable");
            }
        }
        throw new IOException("could not allocate an archive folder");
    }

    private static void writeLabel(File folder, String label) throws IOException {
        byte[] bytes = label.getBytes(StandardCharsets.UTF_8);
        File file = new File(folder, LABEL_FILE_NAME);
        try (FileOutputStream out = new FileOutputStream(file, false)) {
            out.write(bytes);
            out.flush();
            try {
                out.getFD().sync();
            } catch (IOException ignored) {
                // Durability is best effort; reads validate and fall back.
            }
        }
    }

    private static String readDisplayName(File folder) {
        String label = readLabel(folder);
        return label == null ? FALLBACK_NAME : label;
    }

    private static String readLabel(File folder) {
        File file = new File(folder, LABEL_FILE_NAME);
        if (!isPlainPath(file)) {
            return null; // never follow a symbolic link
        }
        try (InputStream in = new FileInputStream(file)) {
            byte[] buffer = new byte[MAX_LABEL_BYTES];
            int total = 0;
            while (total < buffer.length) {
                int read = in.read(buffer, total, buffer.length - total);
                if (read < 0) {
                    break;
                }
                total += read;
            }
            if (total == 0) {
                return null;
            }
            if (in.read() >= 0) {
                return null; // oversized metadata is treated as invalid
            }
            String label = sanitizeLabel(
                    new String(buffer, 0, total, StandardCharsets.UTF_8));
            return label.isEmpty() ? null : label;
        } catch (IOException e) {
            return null;
        }
    }

    private static String normalizeLabel(String requested) {
        String label = sanitizeLabel(requested);
        return label.isEmpty() ? DEFAULT_NAME : label;
    }

    /**
     * Collapses whitespace, drops control/format characters and truncates to
     * 60 Unicode code points. The result is display text only.
     */
    private static String sanitizeLabel(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        int limit = Math.min(raw.length(), MAX_LABEL_INPUT_CHARS);
        if (limit < raw.length() && limit > 0
                && Character.isHighSurrogate(raw.charAt(limit - 1))) {
            limit--;
        }

        StringBuilder out = new StringBuilder(Math.min(limit, MAX_NAME_CODE_POINTS));
        boolean pendingSpace = false;
        int count = 0;
        int index = 0;
        while (index < limit && count < MAX_NAME_CODE_POINTS) {
            int codePoint = raw.codePointAt(index);
            index += Character.charCount(codePoint);

            if (codePoint == '\n' || codePoint == '\r'
                    || codePoint == '\t' || codePoint == '\f') {
                if (out.length() > 0) {
                    pendingSpace = true;
                }
                continue;
            }
            if (Character.isISOControl(codePoint)
                    || Character.getType(codePoint) == Character.FORMAT) {
                continue;
            }
            if (Character.isWhitespace(codePoint) || Character.isSpaceChar(codePoint)) {
                if (out.length() > 0) {
                    pendingSpace = true;
                }
                continue;
            }
            if (pendingSpace && count < MAX_NAME_CODE_POINTS) {
                out.append(' ');
                count++;
            }
            pendingSpace = false;
            if (count >= MAX_NAME_CODE_POINTS) {
                break;
            }
            out.appendCodePoint(codePoint);
            count++;
        }
        return out.toString();
    }

    private static boolean isOpaqueUuid(String name) {
        if (name == null || name.length() != 36) {
            return false;
        }
        try {
            // UUID.fromString is lenient on some runtimes; require the
            // canonical lowercase round trip to also block traversal tricks.
            return UUID.fromString(name).toString().equals(name);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static File canonicalOrAbsolute(File file) {
        try {
            return file.getCanonicalFile();
        } catch (IOException e) {
            return file.getAbsoluteFile();
        }
    }

    /**
     * True when the path resolves to exactly itself, i.e. no component is a
     * symbolic link. Paths are built from a canonical root, so equality is a
     * correct and cheap symlink rejection on both Android and JVM tests.
     */
    private static boolean isPlainPath(File file) {
        try {
            return file.getCanonicalPath().equals(file.getAbsolutePath());
        } catch (IOException e) {
            return false;
        }
    }
}
