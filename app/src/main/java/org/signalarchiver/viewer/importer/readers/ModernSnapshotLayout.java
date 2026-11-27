package org.signalarchiver.viewer.importer;

import java.io.IOException;
import java.time.DateTimeException;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * JDK17-only, read-only structural resolver for a Signal archive directory returned by the
 * Android folder picker. It never constructs paths from entry names, never writes, never
 * reads bytes and never descends into shared media subdirectories. Every access is through
 * the opaque {@link Entry} listing supplied by the caller.
 *
 * <p>Accepted selections:
 * <ul>
 *   <li>a direct root named {@code SignalBackups} that contains a {@code files} directory;</li>
 *   <li>a renamed root that contains a {@code files} directory and at least one valid
 *       {@code signal-backup-YYYY-MM-DD-HH-mm-ss} child directory;</li>
 *   <li>a wrapper directory containing exactly one such {@code SignalBackups} child.</li>
 * </ul>
 * Any other selection yields an empty list; there is no fallback to unrelated siblings.
 *
 * <p>Each candidate is a snapshot directory that contains exactly one regular {@code main}
 * and exactly one regular {@code metadata}. Its {@code files} entry is the snapshot's own
 * manifest ({@code SnapshotFileSystem.FILES_NAME}); absence is allowed, a duplicate or a
 * directory of that name is rejected. Missing {@code main} or {@code metadata} makes a
 * snapshot incomplete and it is ignored. Duplicate critical names, wrong entry types and
 * listings larger than {@value #MAX_ENTRIES} entries are rejected with {@link IOException}.
 * Snapshot names are validated with a strict local {@link LocalDateTime}; anything else
 * (including {@code -tmp} names) is ignored. Candidates are returned newest first.
 *
 * <p>A child whose name is a strictly valid snapshot name but which is not a directory is a
 * critical type error for a recognised archive root and is rejected during root recognition,
 * so such a root can never resolve to an empty candidate list by silently skipping it.
 */
public final class ModernSnapshotLayout {

    /** Maximum entries read from any single directory listing. */
    public static final int MAX_ENTRIES = 4096;

    private static final String SIGNAL_BACKUPS = "SignalBackups";
    private static final String MAIN = "main";
    private static final String METADATA = "metadata";
    private static final String FILES = "files";
    private static final String SNAPSHOT_PREFIX = "signal-backup-";

    private static final Pattern SNAPSHOT_NAME = Pattern.compile(
            "^signal-backup-([0-9]{4})-([0-9]{2})-([0-9]{2})-([0-9]{2})-([0-9]{2})-([0-9]{2})\\z");

    private ModernSnapshotLayout() {}

    /** Opaque read-only handle. The resolver only compares exact names. */
    public interface Entry {
        String name();
        boolean directory();
        List<? extends Entry> children() throws IOException;
    }

    /** Immutable validated snapshot candidate. */
    public static final class Snapshot {
        private final String name;
        private final Entry metadata;
        private final Entry main;
        private final Entry snapshotManifest;
        private final Entry sharedMedia;
        private final LocalDateTime timestamp;

        private Snapshot(String name, Entry metadata, Entry main,
                         Entry snapshotManifest, Entry sharedMedia, LocalDateTime timestamp) {
            this.name = name;
            this.metadata = metadata;
            this.main = main;
            this.snapshotManifest = snapshotManifest;
            this.sharedMedia = sharedMedia;
            this.timestamp = timestamp;
        }

        public String name() { return name; }
        public Entry metadata() { return metadata; }
        public Entry main() { return main; }
        /** This snapshot's own regular {@code files} manifest, or {@code null} when absent. */
        public Entry snapshotManifest() { return snapshotManifest; }
        /** The archive root {@code files} directory holding shared media, or {@code null}. */
        public Entry sharedMedia() { return sharedMedia; }
    }

    public static List<Snapshot> discover(Entry selectedDirectory) throws IOException {
        Objects.requireNonNull(selectedDirectory, "selectedDirectory");
        List<Entry> selectedListing = listChildren(selectedDirectory);
        Resolved resolved = resolveRoot(selectedDirectory, selectedListing);
        if (resolved == null) return Collections.emptyList();

        Map<String, List<Entry>> byName = index(resolved.listing);
        Entry rootFiles = single(byName, FILES, true);

        List<Snapshot> candidates = new ArrayList<>();
        for (Map.Entry<String, List<Entry>> bucket : byName.entrySet()) {
            String name = bucket.getKey();
            if (!name.startsWith(SNAPSHOT_PREFIX)) continue;
            LocalDateTime timestamp = parseTimestamp(name);
            if (timestamp == null) continue;
            List<Entry> occurrences = bucket.getValue();
            if (occurrences.size() != 1) {
                throw new IOException("duplicate snapshot directory: " + name);
            }
            Entry snapshotDirectory = occurrences.get(0);
            if (!snapshotDirectory.directory()) {
                throw new IOException("snapshot entry is not a directory: " + name);
            }

            Map<String, List<Entry>> children = index(listChildren(snapshotDirectory));
            Entry main = required(children, MAIN, name);
            Entry metadata = required(children, METADATA, name);
            if (main == null || metadata == null) continue;
            Entry manifest = required(children, FILES, name);

            candidates.add(new Snapshot(name, metadata, main, manifest, rootFiles, timestamp));
        }

        candidates.sort((left, right) -> {
            int order = right.timestamp.compareTo(left.timestamp);
            return order != 0 ? order : left.name.compareTo(right.name);
        });
        return Collections.unmodifiableList(candidates);
    }

    private static Entry required(Map<String, List<Entry>> byName, String name, String snapshot)
            throws IOException {
        List<Entry> list = byName.get(name);
        if (list == null) return null;
        if (list.size() > 1) throw new IOException("duplicate " + name + " in " + snapshot);
        Entry entry = list.get(0);
        if (entry.directory()) throw new IOException(name + " is not a regular file in " + snapshot);
        return entry;
    }

    private static Entry single(Map<String, List<Entry>> byName, String name, boolean directory)
            throws IOException {
        List<Entry> list = byName.get(name);
        if (list == null) return null;
        if (list.size() > 1) throw new IOException("duplicate " + name);
        Entry entry = list.get(0);
        if (entry.directory() != directory) {
            throw new IOException(name + (directory ? " must be a directory" : " must be a regular file"));
        }
        return entry;
    }

    private static final class Resolved {
        final Entry directory;
        final List<Entry> listing;
        Resolved(Entry directory, List<Entry> listing) {
            this.directory = directory;
            this.listing = listing;
        }
    }

    private static Resolved resolveRoot(Entry selected, List<Entry> selectedListing)
            throws IOException {
        Entry signal = null;
        int signalCount = 0;
        for (Entry entry : selectedListing) {
            if (SIGNAL_BACKUPS.equals(entry.name())) {
                signalCount++;
                signal = entry;
            }
        }
        if (signalCount > 1) throw new IOException("duplicate " + SIGNAL_BACKUPS);
        if (signal != null && !signal.directory()) {
            throw new IOException(SIGNAL_BACKUPS + " is not a directory");
        }

        if (looksLikeRoot(selected, selectedListing)) {
            return new Resolved(selected, selectedListing);
        }
        if (signal != null) {
            List<Entry> wrappedListing = listChildren(signal);
            if (looksLikeRoot(signal, wrappedListing)) {
                return new Resolved(signal, wrappedListing);
            }
        }
        return null;
    }

    private static boolean looksLikeRoot(Entry directory, List<Entry> listing) throws IOException {
        int filesCount = 0;
        boolean filesDirectory = false;
        boolean snapshotNameSeen = false;
        boolean snapshotDirectory = false;
        String wrongTypeSnapshot = null;
        for (Entry entry : listing) {
            String name = entry.name();
            if (name == null) continue;
            if (FILES.equals(name)) {
                filesCount++;
                if (entry.directory()) filesDirectory = true;
            } else if (name.startsWith(SNAPSHOT_PREFIX)) {
                snapshotNameSeen = true;
                if (parseTimestamp(name) != null) {
                    if (entry.directory()) snapshotDirectory = true;
                    else if (wrongTypeSnapshot == null) wrongTypeSnapshot = name;
                }
            }
        }
        boolean namedRoot = SIGNAL_BACKUPS.equals(directory.name());
        boolean intended = namedRoot || snapshotNameSeen;
        if (filesCount > 1) throw new IOException("duplicate " + FILES);
        if (filesCount == 1 && !filesDirectory && intended) {
            throw new IOException(FILES + " must be a directory");
        }
        if (wrongTypeSnapshot != null && (namedRoot || filesDirectory)) {
            throw new IOException("snapshot entry is not a directory: " + wrongTypeSnapshot);
        }
        if (!filesDirectory) return false;
        return namedRoot || snapshotDirectory;
    }

    private static Map<String, List<Entry>> index(List<Entry> listing) throws IOException {
        Map<String, List<Entry>> byName = new LinkedHashMap<>();
        for (Entry entry : listing) {
            String name = entry.name();
            if (name == null || name.isEmpty()) {
                throw new IOException("entry with missing name");
            }
            if (name.indexOf('/') >= 0 || name.indexOf('\\') >= 0 || name.indexOf('\0') >= 0) {
                throw new IOException("entry with invalid name");
            }
            byName.computeIfAbsent(name, key -> new ArrayList<>()).add(entry);
        }
        return byName;
    }

    private static List<Entry> listChildren(Entry directory) throws IOException {
        if (!directory.directory()) throw new IOException("Not a directory");
        List<? extends Entry> raw = directory.children();
        if (raw == null) throw new IOException("Null directory listing");
        if (raw.size() > MAX_ENTRIES) {
            throw new IOException("Directory listing too large: " + raw.size());
        }
        List<Entry> copy = new ArrayList<>(raw.size());
        for (Entry entry : raw) {
            if (entry == null) throw new IOException("Null directory entry");
            copy.add(entry);
        }
        return copy;
    }

    private static LocalDateTime parseTimestamp(String name) {
        Matcher matcher = SNAPSHOT_NAME.matcher(name);
        if (!matcher.matches()) return null;
        try {
            return LocalDateTime.of(
                    Integer.parseInt(matcher.group(1)),
                    Integer.parseInt(matcher.group(2)),
                    Integer.parseInt(matcher.group(3)),
                    Integer.parseInt(matcher.group(4)),
                    Integer.parseInt(matcher.group(5)),
                    Integer.parseInt(matcher.group(6)));
        } catch (DateTimeException | NumberFormatException failure) {
            return null;
        }
    }
}
