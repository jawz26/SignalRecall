package org.signalarchiver.viewer.store;

import android.content.ContentValues;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import org.signalarchiver.backup.ExportEvidence;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.BooleanSupplier;

import com.example.signalarchivereader.backup.BackupException;
import com.example.signalarchivereader.backup.LegacyAuthenticatedProjection;
import com.example.signalarchivereader.backup.LegacyPreview;
import com.example.signalarchivereader.backup.LegacyLayoutReader;
import android.media.MediaDataSource;

/**
 * App-private archive. SQLite indexes keyed opaque IDs and row order.
 * User content (including timestamps, chat names, and omission counts) is AEAD encrypted.
 * Structural metadata such as row counts, lengths, and associations is visible on disk.
 * Construct/use/close on the caller's serial storage worker.
 */
public final class Vault implements AutoCloseable {
    private static final String HEADER = "archive.key";
    private static final String DB = "archive.sqlite";
    private static final String PUBLISHED = "vault-v1";
    private static final int MAX_FIELD = 512 * 1024;
    private final SQLiteDatabase db;
    private final VaultCrypto crypto;
    private final VaultStreamMedia streamed;
    private final LegacyArchivePages legacyPages;
    private final VaultCalls calls;
    private final VaultModernFrames modernFrames;
    private Boolean hasStreamed;
    private boolean importing;

    private Vault(SQLiteDatabase db, VaultCrypto crypto) throws IOException {
        this.db = db;
        this.crypto = crypto;
        this.streamed = new VaultStreamMedia(db, crypto);
        this.legacyPages = new LegacyArchivePages(db, crypto, streamed);
        this.calls = new VaultCalls(db, crypto);
        this.modernFrames = new VaultModernFrames(db, crypto);
    }

    public static boolean exists(File dir) {
        return new File(archiveLocation(dir), HEADER).isFile();
    }

    private static File archiveLocation(File dir) {
        File published = new File(dir, PUBLISHED);
        // Preserve the initial developer build's direct layout.
        return published.exists() ? published : dir;
    }

    public static synchronized Vault create(File dir, char[] password) throws IOException, GeneralSecurityException {
        if (!dir.isDirectory() && !dir.mkdirs()) throw new IOException("Cannot create archive directory");
        File published = new File(dir, PUBLISHED);
        if (published.exists() || new File(dir, HEADER).exists() || new File(dir, DB).exists())
            throw new IOException("Archive files already exist");
        byte[] wrapped = VaultCrypto.createHeader(password);
        File draft = Files.createTempDirectory(dir.toPath(), "creating-").toFile();
        // The draft contains only an empty database and wrapped key. An interrupted setup
        // leaves the final name free, so a later creation can succeed without deleting files.
        try {
            try (FileOutputStream out = new FileOutputStream(new File(draft, HEADER))) {
                out.write(wrapped);
                out.getFD().sync();
            }
            try (SQLiteDatabase database = openDatabase(new File(draft, DB),true)) {
                database.beginTransaction();
                try {
                    database.execSQL("CREATE TABLE chats (token TEXT PRIMARY KEY NOT NULL, payload BLOB NOT NULL)");
                    database.execSQL("CREATE TABLE messages (seq INTEGER PRIMARY KEY, chat TEXT NOT NULL REFERENCES chats(token), token TEXT NOT NULL UNIQUE, payload BLOB NOT NULL)");
                    database.execSQL("CREATE INDEX message_page ON messages(chat,seq)");
                    database.execSQL("CREATE TABLE summary (id INTEGER PRIMARY KEY CHECK(id=1), payload BLOB NOT NULL)");
                    database.setVersion(1);
                    database.setTransactionSuccessful();
                } finally { database.endTransaction(); }
            }
            Files.move(draft.toPath(), published.toPath(), StandardCopyOption.ATOMIC_MOVE);
        } finally {
            if (draft.isDirectory()) {
                SQLiteDatabase.deleteDatabase(new File(draft, DB));
                new File(draft, HEADER).delete();
                draft.delete();
            }
        }
        return open(dir, password);
    }

    public static Vault open(File dir, char[] password) throws IOException, GeneralSecurityException {
        dir = archiveLocation(dir);
        File headerFile = new File(dir,HEADER);
        byte[] header = new byte[VaultCrypto.HEADER_SIZE];
        try (DataInputStream input = new DataInputStream(new FileInputStream(headerFile))) {
            input.readFully(header);
            if (input.read() != -1) throw new IOException("Invalid archive header length");
        }
        VaultCrypto cipher = VaultCrypto.unlock(header,password);
        SQLiteDatabase database = null;
        boolean ready = false;
        try {
            database = openDatabase(new File(dir,DB),false);
            int version = database.getVersion();
            if (version < 1 || version > 4) throw new IOException("Unsupported archive database");
            if (version == 1) {
                VaultV1Migration.migrate(database, cipher, null);
                if (database.getVersion() != 2) throw new IOException("Archive migration failed");
                version = 2;
            }
            if (version == 2) {
                VaultV3Schema.migrate(database, null);
                if (database.getVersion() != 3) throw new IOException("Archive migration failed");
                version = 3;
            }
            if (version == 3) {
                VaultV4Schema.migrate(database, null);
                if (database.getVersion() != 4) throw new IOException("Archive migration failed");
                version = 4;
            }
            if (database.getVersion() != 4) throw new IOException("Archive migration failed");
            VaultV4Schema.verifyAtV4(database);
            Vault opened = new Vault(database, cipher);
            ready = true;
            return opened;
        } finally {
            if (!ready) {
                if (database != null) database.close();
                cipher.close();
            }
        }
    }

    private static SQLiteDatabase openDatabase(File file, boolean create) {
        int flags = SQLiteDatabase.OPEN_READWRITE | SQLiteDatabase.NO_LOCALIZED_COLLATORS;
        if (create) flags |= SQLiteDatabase.CREATE_IF_NECESSARY;
        // The default corruption handler deletes the database. An archive must survive diagnosis.
        SQLiteDatabase database = SQLiteDatabase.openDatabase(file.getAbsolutePath(),null,flags,
                damaged -> { throw new android.database.sqlite.SQLiteDatabaseCorruptException("Archive database damaged"); });
        try {
            database.setForeignKeyConstraintsEnabled(true);
            return database;
        } catch (RuntimeException e) { database.close(); throw e; }
    }

    public boolean hasImport() {
        if (legacyPages.hasImport()) return true;
        try (Cursor cursor=db.rawQuery("SELECT 1 FROM summary WHERE id=1 UNION ALL SELECT 1 FROM source_v3 LIMIT 1",null)) {
            return cursor.moveToFirst();
        }
    }

    private long[] textOnlyOmissions() throws IOException, GeneralSecurityException {
        long[] counts = {0, 0};
        try (Cursor cursor = db.rawQuery("SELECT payload FROM summary WHERE id=1", null)) {
            if (cursor.moveToFirst()) {
                byte[] bytes = crypto.decrypt("summary", cursor.getBlob(0));
                try (DataInputStream in = reader(bytes)) {
                    counts[0] = in.readLong();
                    counts[1] = in.readLong();
                } finally { Arrays.fill(bytes, (byte)0); }
            }
        }
        return counts;
    }

    public long[] omissions() throws IOException, GeneralSecurityException {
        ImportNotices notices = importNotices();
        return new long[]{notices.skippedRecords(),
                Math.addExact(notices.skippedBinaryRecords(), notices.unavailableAttachments())};
    }

    public record ImportNotices(long skippedRecords, long skippedBinaryRecords, long unavailableAttachments) {}

    public ImportNotices importNotices() throws IOException, GeneralSecurityException {
        long[] counts = textOnlyOmissions();
        return new ImportNotices(counts[0], counts[1], unavailableAttachments());
    }

    public long unavailableAttachments() throws IOException, GeneralSecurityException {
        long unavailable = legacyPages.omissions();
        for (var header : VaultSourcePublisher.headers(db, crypto)) {
            if (Legacy298Display.localNames(header.displayNames())) {
                unavailable = Math.addExact(unavailable,
                        Integer.parseInt(header.displayNames().get(Legacy298Display.OMITTED_MEDIA)));
            }
        }
        return unavailable;
    }


    public Import beginImport() {
        if (importing) throw new IllegalStateException("Import already in progress");
        db.beginTransaction();
        try {
            if (hasImport()) throw new IllegalStateException("This archive already contains a backup");
            try { VaultV1Migration.requireLegacyImportAllowed(db); }
            catch (IOException e) { throw new IllegalStateException("Legacy import unavailable", e); }
            importing = true;
            return new Import();
        } catch (RuntimeException e) { db.endTransaction(); throw e; }
    }

    /**
     * Reads and authenticates one legacy backup. Returns false when the same
     * encrypted backup bytes were already imported by this reader.
     */
    // --- M3 staged retained-source entrypoints (separate from importLegacyBackup) ---

    boolean importRetainedLegacy(InputStream source, String passphrase,
            BooleanSupplier cancelled) throws IOException, GeneralSecurityException {
        if (importing || db.inTransaction()) {
            throw new IllegalStateException("Import already in progress");
        }
        if (db.getVersion() != 4) {
            throw new IOException("Retained source publication requires archive version 4");
        }
        VaultSourcePublisher.Batch batch =
                LegacyVaultRows.read(source, passphrase, cancelled);
        return publishRetainedSource(batch, cancelled);
    }

    boolean publishRetainedSource(VaultSourcePublisher.Batch batch,
            BooleanSupplier cancelled) throws IOException, GeneralSecurityException {
        return publishRetainedSource(batch, null, cancelled);
    }

    private boolean publishRetainedSource(VaultSourcePublisher.Batch batch,
            VaultSourcePublisher.SourceBinding binding, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        return publishRetainedSource(batch, binding, null, null, cancelled);
    }

    private boolean publishRetainedSource(VaultSourcePublisher.Batch batch, VaultSourcePublisher.SourceBinding binding,
            ExportEvidence.Selected exportEvidence, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        return publishRetainedSource(batch, binding, exportEvidence, null, cancelled);
    }

    private boolean publishRetainedSource(VaultSourcePublisher.Batch batch, VaultSourcePublisher.SourceBinding binding,
            ExportEvidence.Selected exportEvidence, Map<String, String> displayNames, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        return publishRetainedSource(batch, binding, exportEvidence, displayNames, cancelled, null);
    }

    private boolean publishRetainedSource(VaultSourcePublisher.Batch batch, VaultSourcePublisher.SourceBinding binding,
            ExportEvidence.Selected exportEvidence, Map<String, String> displayNames, BooleanSupplier cancelled,
            NativeModernSelection prior) throws IOException, GeneralSecurityException {
        if (importing || db.inTransaction()) {
            throw new IllegalStateException("Import already in progress");
        }
        if (db.getVersion() != 4) {
            throw new IOException("Retained source publication requires archive version 4");
        }
        importing = true;
        try {
            boolean added;
            if (prior == null) {
                added = VaultSourcePublisher.publish(db, crypto, batch, binding, exportEvidence, displayNames, cancelled);
            } else {
                db.beginTransaction();
                try {
                    requireSameNativeModernProof(prior);
                    added = VaultSourcePublisher.publishInTransaction(
                            db, crypto, batch, binding, exportEvidence, displayNames, cancelled);
                    checkCancelled(cancelled);
                    db.setTransactionSuccessful();
                } finally {
                    db.endTransaction();
                }
            }
            if (added) {
                mergedCache = null;
                summaryCache = null;
                streamedMergeCache = null;
            }
            return added;
        } finally {
            importing = false;
        }
    }

    // Optional staged-test read-back only; not a general read path.
    VaultSourcePublisher.Batch readRetainedSource(String format, String digest)
            throws IOException, GeneralSecurityException {
        return VaultSourcePublisher.read(db, crypto, format, digest);
    }

    boolean importRetainedModern(
            org.signalarchiver.viewer.importer.ModernSnapshotLayout.Snapshot snapshot,
            char[] recoveryKey, java.nio.file.Path spoolDirectory, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        if (importing || db.inTransaction()) {
            throw new IllegalStateException("Import already in progress");
        }
        if (db.getVersion() != 4) {
            throw new IOException("Retained source publication requires archive version 4");
        }
        VaultSourcePublisher.Batch batch =
                org.signalarchiver.viewer.importer.readers.ModernVaultRows.read(
                        snapshot, recoveryKey, spoolDirectory, cancelled);
        return publishRetainedSource(batch, cancelled);
    }

    public static final class ExistingTextOnlySourceException extends IOException {
        public ExistingTextOnlySourceException() { super("Backup is already stored as a text-only import"); }
    }

    @FunctionalInterface
    public interface LegacySelectionReopener {
        InputStream open() throws IOException;
    }

    public static final class GuardedLegacyTrialException extends IOException {
        public GuardedLegacyTrialException(IOException cause) {
            super("Guarded legacy trial failed; wider-layout fallback is disabled", cause);
        }
    }

    private record LegacyCompactFallback(String digest, UUID owner) {}
    private record LegacyNativeTrial(boolean added, LegacyCompactFallback fallback) {}

    private record NativeModernSelection(String source, byte[] backupId, long frameCount) {
        private NativeModernSelection {
            backupId = backupId.clone();
        }

        @Override
        public byte[] backupId() {
            return backupId.clone();
        }
    }

    public boolean importPickedLegacy(InputStream source, String passphrase, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        return importPickedLegacy(source, passphrase, cancelled, null);
    }

    public boolean importPickedLegacy(InputStream source, String passphrase, BooleanSupplier cancelled,
                                      LegacySelectionReopener reopener)
            throws IOException, GeneralSecurityException {
        checkCancelled(cancelled);
        var buffered = new java.io.BufferedInputStream(source);
        if (!LegacyLayoutReader.preferAccountAwareReader(buffered, passphrase)) {
            return importStreamedLegacy(buffered, passphrase, cancelled);
        }

        var prior = reopener == null ? null : nativeModernProofForLegacyTrial();
        if (prior == null) {
            return publishPickedLegacy(LegacyVaultRows.read(buffered, passphrase, cancelled, true), cancelled, null);
        }

        try {
            var trial = importLegacyNativeTrial(buffered, passphrase, cancelled, prior);
            if (trial.fallback() == null) return trial.added();

            // Trial staging has rolled back before we ask the same picker selection to open again.
            checkCancelled(cancelled);
            LegacyVaultRows.Retained retained;
            try (InputStream reopened = reopener.open()) {
                if (reopened == null) throw new IOException("Backup document unavailable");
                retained = LegacyVaultRows.read(reopened, passphrase, cancelled, true);
            }
            var fallback = trial.fallback();
            if (!fallback.digest().equals(retained.batch().digest())) {
                throw new IOException("Selected legacy document changed");
            }
            var owner = retained.owner();
            if (owner == null || !fallback.owner().toString().equals(owner.selfAci())
                    || !Arrays.equals(prior.backupId(), owner.backupId())) {
                throw new IOException("Authenticated legacy proof does not match native modern source");
            }
            return publishPickedLegacy(retained, cancelled, prior);
        } catch (LegacyAuthenticatedProjection.StreamRequired | BackupException.UnsupportedProfile layout) {
            throw new GuardedLegacyTrialException(layout);
        }
    }

    private boolean publishPickedLegacy(LegacyVaultRows.Retained retained, BooleanSupplier cancelled,
                                        NativeModernSelection prior)
            throws IOException, GeneralSecurityException {
        checkCancelled(cancelled);
        if (VaultV1Migration.hasAuthenticatedLegacyImport(db, crypto, retained.batch().digest())) {
            throw new ExistingTextOnlySourceException();
        }
        var owner = retained.owner();
        VaultSourcePublisher.SourceBinding binding = null;
        if (owner != null) {
            byte[] profile = owner.takeProfileKey();
            try {
                var retainedKey = profile == null ? null
                        : new ExportEvidence.ProfileKey(okio.ByteString.of(profile));
                binding = new VaultSourcePublisher.SourceBinding(
                        privateBinding(owner.backupId()), owner.selfAci(), retainedKey);
            } finally {
                if (profile != null) Arrays.fill(profile, (byte) 0);
            }
        }
        Map<String, String> displayNames =
                binding != null || Legacy298Display.localNames(retained.displayNames())
                        ? retained.displayNames() : null;
        return publishRetainedSource(retained.batch(), binding, null, displayNames, cancelled, prior);
    }

    private NativeModernSelection nativeModernProofForLegacyTrial()
            throws IOException, GeneralSecurityException {
        // Sole-source query: do not replace with the legacy migration lookup.
        String source = modernFrames.exportableSource();
        if (source == null) return null;

        var proof = modernFrames.verifiedProof(source);
        byte[] backupId = proof.backupId();
        if (proof.legacyOwner() != null || proof.preview() != null
                || backupId == null || backupId.length != 16) {
            return null;
        }
        return new NativeModernSelection(source, backupId, proof.frameCount());
    }

    private void requireSameNativeModernProof(NativeModernSelection expected)
            throws IOException, GeneralSecurityException {
        String currentSource = modernFrames.exportableSource();
        if (!java.util.Objects.equals(expected.source(), currentSource)) {
            throw new IOException("Native modern proof changed");
        }

        var current = modernFrames.verifiedProof(currentSource);
        if (current.legacyOwner() != null || current.preview() != null
                || current.frameCount() != expected.frameCount()
                || !Arrays.equals(current.backupId(), expected.backupId())) {
            throw new IOException("Native modern proof changed");
        }
    }

    private LegacyNativeTrial importLegacyNativeTrial(InputStream source, String passphrase,
                                                      BooleanSupplier cancelled, NativeModernSelection prior)
            throws IOException, GeneralSecurityException {
        if (importing || db.inTransaction()) throw new IOException("Archive is busy");
        importing = true;
        try {
            db.beginTransaction();
            try {
                LegacyCompactFallback fallback;
                // The selected stream and staging resources close before commit or a compact retry.
                try (source) {
                    requireSameNativeModernProof(prior);
                    var staging = streamed.new Staging(cancelled);
                    try (var pages = legacyPages.new Writer(staging.sourceToken(), cancelled);
                         var export = new LegacyExportStage(db, crypto, cancelled)) {
                        var decoded = LegacyLayoutReader.readForExport(
                                source, passphrase, staging::sink, pages, cancelled, export);
                        checkCancelled(cancelled);
                        if (VaultV1Migration.hasAuthenticatedLegacyImport(db, crypto, decoded.digest())) {
                            throw new ExistingTextOnlySourceException();
                        }
                        if (!staging.finish(decoded)) return new LegacyNativeTrial(false, null);
                        if (hasRetainedLegacyRows(decoded, pages)) pages.discard();
                        else pages.finish(decoded);
                        calls.publish(staging.sourceToken(), decoded.calls());

                        try (var frames = modernFrames.begin(staging.sourceToken())) {
                            if (!export.capture(decoded, frames)) frames.finish(null, false);
                        }

                        var proof = modernFrames.verifiedProof(staging.sourceToken());
                        if (proof.legacyOwner() == null || !Arrays.equals(proof.backupId(), prior.backupId())) {
                            throw new IOException("Authenticated legacy proof does not match native modern source");
                        }
                        fallback = proof.preview() == null
                                ? null : new LegacyCompactFallback(decoded.digest(), proof.legacyOwner());
                    }
                }
                checkCancelled(cancelled);
                if (fallback != null) return new LegacyNativeTrial(false, fallback);
                db.setTransactionSuccessful();
            } finally {
                db.endTransaction();
            }

            legacyPages.committed();
            mergedCache = null;
            summaryCache = null;
            streamedMergeCache = null;
            hasStreamed = null;
            return new LegacyNativeTrial(true, null);
        } finally {
            importing = false;
        }
    }

    public boolean importSignalXml(InputStream source, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        if (importing || db.inTransaction()) throw new IOException("Archive is busy");
        importing = true;
        try {
            db.beginTransaction();
            try {
                var staging = streamed.new Staging(cancelled);
                try (var pages = legacyPages.new Writer(staging.sourceToken(), cancelled)) {
                    var decoded = SignalXmlImport.read(source, pages, cancelled);
                    checkCancelled(cancelled);
                    if (!staging.finish(decoded)) return false;
                    pages.finish(decoded);
                    checkCancelled(cancelled);
                    db.setTransactionSuccessful();
                }
            } finally { db.endTransaction(); }
            legacyPages.committed();
            mergedCache = null;
            summaryCache = null;
            streamedMergeCache = null;
            hasStreamed = null;
            return true;
        } finally { importing = false; }
    }

    public boolean importStreamedLegacy(InputStream source, String passphrase, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        if (importing || db.inTransaction()) throw new IOException("Archive is busy");
        importing = true;
        try {
            db.beginTransaction();
            try {
                var staging = streamed.new Staging(cancelled);
                try (var pages = legacyPages.new Writer(staging.sourceToken(), cancelled);
                     var export = new LegacyExportStage(db, crypto, cancelled)) {
                    var decoded = LegacyLayoutReader.readForExport(source, passphrase, staging::sink, pages, cancelled, export);
                    checkCancelled(cancelled);
                    if (VaultV1Migration.hasAuthenticatedLegacyImport(db, crypto, decoded.digest())) {
                        throw new ExistingTextOnlySourceException();
                    }
                    if (!staging.finish(decoded)) return false;
                    if (hasRetainedLegacyRows(decoded, pages)) pages.discard();
                    else pages.finish(decoded);
                    calls.publish(staging.sourceToken(), decoded.calls());
                    try (var frames = modernFrames.begin(staging.sourceToken())) {
                        if (!export.capture(decoded, frames)) frames.finish(null, false);
                    } catch (ArchiveExportException refused) {
                        // An ambiguous owner does not prevent viewing the authenticated source.
                        if (refused.reason() != ArchiveExportException.Reason.UNVERIFIED_ACCOUNT) throw refused;
                    }
                    checkCancelled(cancelled);
                }
                db.setTransactionSuccessful();
            } finally { db.endTransaction(); }
            legacyPages.committed();
            mergedCache = null;
            summaryCache = null;
            streamedMergeCache = null;
            hasStreamed = null;
            return true;
        } finally { importing = false; }
    }

    public boolean hasLegacyExportDiagnostic() {
        return legacyPages.hasImport();
    }

    public String inspectLegacyExport(InputStream input, String passphrase, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        if (importing || db.inTransaction()) throw new ArchiveExportException(ArchiveExportException.Reason.BUSY);
        var scan = LegacyLayoutReader.diagnose(input, passphrase, cancelled);
        checkCancelled(cancelled);
        String source = streamed.verifiedSource(scan.digest());
        if (source == null || !legacyPages.verifiesSource(source, scan.messageCount())) {
            throw new ArchiveExportException(ArchiveExportException.Reason.UNMATCHED_LEGACY_SOURCE);
        }
        checkCancelled(cancelled);
        return scan.report();
    }


    public String inspectLegacyParticipantOmissions(InputStream input, String passphrase, Path cache,
                                                     BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        var preview = legacyExportPreview();
        int expected = preview == null ? 0 : preview.participantOmissionCount();
        if (expected == 0) throw new ArchiveExportException(ArchiveExportException.Reason.INVALID_EVIDENCE);
        checkCancelled(cancelled);
        File scratch = Files.createTempFile(cache, "participant-scan-", ".sqlite").toFile();
        try (var stagingDb = openDatabase(scratch, true)) {
            stagingDb.beginTransaction();
            try (var export = new LegacyExportStage(stagingDb, crypto, cancelled, true)) {
                var decoded = LegacyLayoutReader.readForExport(input, passphrase,
                        (row, id, size) -> OutputStream.nullOutputStream(), export, cancelled, export);
                checkCancelled(cancelled);
                if (!preview.source().equals(streamed.verifiedSource(decoded.digest()))
                        || !legacyPages.verifiesSource(preview.source(), decoded.messageCount())) {
                    throw new ArchiveExportException(ArchiveExportException.Reason.UNMATCHED_LEGACY_SOURCE);
                }
                return export.describeParticipantOmissions(decoded, expected);
            } finally { stagingDb.endTransaction(); }
        } finally {
            SQLiteDatabase.deleteDatabase(scratch);
        }
    }

    public boolean refreshLegacyExportDetails(InputStream input, String passphrase, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        return refreshLegacyExportDetails(input, passphrase, cancelled, false).changed();
    }

    public boolean rebuildLegacyExportDetails(InputStream input, String passphrase, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        return rebuildLegacyExportDetailsWithReport(input, passphrase, cancelled).changed();
    }

    public record LegacyExportRebuildResult(boolean changed, String report) {}

    public LegacyExportRebuildResult rebuildLegacyExportDetailsWithReport(
            InputStream input, String passphrase, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        return refreshLegacyExportDetails(input, passphrase, cancelled, true);
    }

    private LegacyExportRebuildResult refreshLegacyExportDetails(InputStream input, String passphrase,
                                                                  BooleanSupplier cancelled, boolean rebuild)
            throws IOException, GeneralSecurityException {
        if (importing || db.inTransaction()) throw new ArchiveExportException(ArchiveExportException.Reason.BUSY);
        importing = true;
        try {
            var result = new LegacyExportRebuildResult(true, null);
            db.beginTransaction();
            try {
                try (var export = new LegacyExportStage(db, crypto, cancelled)) {
                    var decoded = LegacyLayoutReader.readForExport(input, passphrase,
                            (row, id, size) -> OutputStream.nullOutputStream(), export, cancelled, export);
                    checkCancelled(cancelled);
                    String source = streamed.verifiedSource(decoded.digest());
                    if (source == null || !legacyPages.verifiesSource(source, decoded.messageCount())) {
                        throw new ArchiveExportException(ArchiveExportException.Reason.UNMATCHED_LEGACY_SOURCE);
                    }
                    if (rebuild) {
                        checkCancelled(cancelled);
                        result = modernFrames.rebuildLegacy(source, decoded, export, cancelled);
                        if (!result.changed()) return result;
                    } else {
                        if (modernFrames.hasFrames(source)) {
                            modernFrames.preview(source); // Authenticate the existing proof before reusing it.
                            return new LegacyExportRebuildResult(false, null);
                        }
                        try (var writer = modernFrames.begin(source)) {
                            if (!export.capture(decoded, writer)) throw legacyExportRefusal(decoded.exportGap(), true);
                        }
                    }
                    checkCancelled(cancelled);
                }
                db.setTransactionSuccessful();
            } finally { db.endTransaction(); }
            streamedMergeCache = null;
            return result;
        } finally { importing = false; }
    }

    private boolean hasRetainedLegacyRows(LegacyLayoutReader.Source source, LegacyArchivePages.Writer pages)
            throws IOException, GeneralSecurityException {
        String format = VaultSourcePublisher.LEGACY_BACKUP;
        for (var header : VaultSourcePublisher.headers(db, crypto)) {
            if (!format.equals(header.format()) || !source.digest().equals(header.digest())) continue;
            var old = VaultSourcePublisher.read(db, crypto, format, source.digest());
            if (old.rows().size() != source.messageCount()) throw new IOException("Existing legacy source count differs");
            // The same authenticated backup may already have rows in a previous app release.
            // Attach newly retained bytes to those rows while keeping their IDs and display.
            for (var row : old.rows()) {
                if (!pages.contains(row.sourceRecordId())) throw new IOException("Existing legacy message ID differs");
            }
            return true;
        }
        return false;
    }

    public boolean importPickedModern(org.signalarchiver.viewer.importer.ModernSnapshotLayout.Snapshot snapshot,
            char[] recoveryKey, java.nio.file.Path spoolDirectory, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        return importModern(snapshot, recoveryKey, spoolDirectory, cancelled).added();
    }

    public record ModernImportResult(boolean added, int omittedMessages) {}

    public ModernImportResult importModern(
            org.signalarchiver.viewer.importer.ModernSnapshotLayout.Snapshot snapshot,
            char[] recoveryKey, java.nio.file.Path spoolDirectory, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        if (importing || db.inTransaction()) throw new IOException("Archive is busy");

        org.signalarchiver.viewer.importer.readers.ModernPagedReader.Projection projected;
        importing = true;
        try {
            db.beginTransaction();
            try {
                // This decision and the four table checks are in the same transaction.
                boolean preferNativeWhenEmpty = genuinelyEmptyForNativeModern();
                byte[] priorLegacyBackupId = legacyBackupIdForMixedImport();
                try {
                    var staging = streamed.new Staging(cancelled);
                    try (var pages = legacyPages.new Writer(staging.sourceToken(), cancelled);
                         var frames = modernFrames.begin(staging.sourceToken())) {
                        projected = org.signalarchiver.viewer.importer.readers.ModernPagedReader.read(
                                snapshot, recoveryKey, spoolDirectory, staging::sink, pages, frames::add,
                                priorLegacyBackupId, preferNativeWhenEmpty, cancelled);
                        checkCancelled(cancelled);

                        // Detect an exact native-source repeat before either placement can publish.
                        if (streamed.verifiedSource(projected.source().digest()) != null) {
                            return new ModernImportResult(false, 0);
                        }

                        if (projected.compact() == null) {
                            if (!staging.finish(projected.source())) {
                                return new ModernImportResult(false, 0);
                            }
                            pages.finish(projected.source());
                            calls.publish(staging.sourceToken(), projected.source().calls());
                            frames.finish(projected.backupId(), projected.exportable());
                            checkCancelled(cancelled);
                            db.setTransactionSuccessful();
                        }
                    }
                } finally {
                    if (priorLegacyBackupId != null) Arrays.fill(priorLegacyBackupId, (byte) 0);
                }
            } finally {
                db.endTransaction();
            }
        } finally {
            importing = false;
        }

        var retained = projected.compact();
        if (retained != null) {
            var binding = new VaultSourcePublisher.SourceBinding(privateBinding(retained.backupId()), null);
            return new ModernImportResult(publishRetainedSource(retained.batch(), binding,
                    retained.exportEvidence(), retained.displayNames(), cancelled), 0);
        }

        legacyPages.committed();
        mergedCache = null;
        summaryCache = null;
        streamedMergeCache = null;
        hasStreamed = null;
        return new ModernImportResult(true, projected.omittedMessages());
    }

    private boolean genuinelyEmptyForNativeModern() {
        try (android.database.Cursor row = db.rawQuery(
                "SELECT (SELECT count(*) FROM source_v3),"
                        + "(SELECT count(*) FROM source_evidence_v4),"
                        + "(SELECT count(*) FROM chats),"
                        + "(SELECT count(*) FROM summary)", null)) {
            return row.moveToFirst()
                    && row.getLong(0) == 0
                    && row.getLong(1) == 0
                    && row.getLong(2) == 0
                    && row.getLong(3) == 0;
        }
    }

    private byte[] legacyBackupIdForMixedImport() throws IOException, GeneralSecurityException {
        String source = modernFrames.exportableSource();
        if (source == null) return null;
        var prior = modernFrames.verifiedProof(source);
        return prior.legacyOwner() != null && prior.preview() == null ? prior.backupId() : null;
    }

    java.util.Optional<ExportEvidence.Selected> readRetainedExportEvidence(String format, String digest)
            throws IOException, GeneralSecurityException {
        return VaultSourcePublisher.readExportEvidence(db, crypto, format, digest);
    }

    private String privateBinding(byte[] id) throws GeneralSecurityException {
        if (id == null || id.length != 16) throw new GeneralSecurityException("Invalid account binding");
        byte[] domain = "verified-signal-account-binding:v1:".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] input = java.util.Arrays.copyOf(domain, domain.length + id.length);
        System.arraycopy(id, 0, input, domain.length, id.length);
        try { return crypto.token(input); }
        finally {
            Arrays.fill(id, (byte) 0);
            Arrays.fill(input, (byte) 0);
        }
    }

    private List<MergedArchive.Conversation> mergedCache;

    private List<Chat> summaryCache;
    private StreamedMergedExport.Plan streamedMergeCache;

    private StreamedMergedExport.Plan streamedMerge() throws IOException, GeneralSecurityException {
        if (streamedMergeCache != null) return streamedMergeCache;
        var proof = modernFrames.mixedProof();
        if (proof == null) return null;
        try {
            streamedMergeCache = StreamedMergedExport.plan(modernFrames, proof, streamed, () -> false);
            return streamedMergeCache;
        } catch (ArchiveExportException unsupported) {
            return null;
        }
    }

    private List<MergedArchive.Conversation> merged() throws IOException, GeneralSecurityException {
        if (mergedCache != null) return mergedCache;
        var sources = new ArrayList<MergedArchive.Source>();
        for (var header : VaultSourcePublisher.headers(db, crypto)) {
            var binding = header.binding();
            sources.add(new MergedArchive.Source(VaultSourcePublisher.read(db, crypto,
                    header.format(), header.digest()), binding == null ? null : binding.accountBinding(),
                    binding == null ? null : binding.legacySelfAci(),
                    header.displayNames()));
        }
        mergedCache = MergedArchive.build(sources);
        return mergedCache;
    }


    public static char[] newExportRecoveryKey() {
        return OfflineSnapshot.newRecoveryKey();
    }

    public record LegacyExportPreview(String source, Map<LegacyLayoutReader.ExportOmission, Integer> omissions) {
        public LegacyExportPreview {
            omissions = Map.copyOf(omissions);
        }

        private static final Set<LegacyLayoutReader.ExportOmission> ALWAYS_REPORTED_OMISSIONS = Set.of(
                LegacyLayoutReader.ExportOmission.IDENTITY, LegacyLayoutReader.ExportOmission.QUOTE,
                LegacyLayoutReader.ExportOmission.QUOTED_MEDIA, LegacyLayoutReader.ExportOmission.TYPE);

        public int participantOmissionCount() {
            return count(LegacyLayoutReader.ExportOmission.IDENTITY);
        }

        private int count(LegacyLayoutReader.ExportOmission reason) {
            return omissions.getOrDefault(reason, 0);
        }

        public boolean rebuildEligible() {
            return omissions.values().stream().anyMatch(count -> count > 0);
        }

        String rebuildCountRefusal(LegacyExportPreview replacement) {
            boolean improved = false;
            for (var reason : LegacyLayoutReader.ExportOmission.values()) {
                int before = count(reason);
                int after = replacement == null ? 0 : replacement.count(reason);
                if (after > before) return "An omission category increased: " + reason.label + ".";
                if (after < before) improved = true;
            }
            return improved ? null : "No export omission counts decreased.";
        }

        String rebuildComparison(LegacyExportPreview replacement) {
            var text = new StringBuilder("Saved → newly scanned omissions\n");
            for (var reason : LegacyLayoutReader.ExportOmission.values()) {
                int before = count(reason);
                int after = replacement == null ? 0 : replacement.count(reason);
                if (before != 0 || after != 0 || ALWAYS_REPORTED_OMISSIONS.contains(reason)) {
                    text.append(reason.label).append(": ").append(before).append(" → ").append(after).append('\n');
                }
            }
            return text.toString().stripTrailing();
        }

        public String description() {
            var text = new StringBuilder();
            for (var reason : LegacyLayoutReader.ExportOmission.values()) {
                Integer count = omissions.get(reason);
                if (count != null) text.append(reason.label).append(": ").append(count).append('\n');
            }
            return text.toString().stripTrailing();
        }
    }

    public LegacyExportPreview legacyExportPreview() throws IOException, GeneralSecurityException {
        if (importing || db.inTransaction()) throw new ArchiveExportException(ArchiveExportException.Reason.BUSY);
        return modernFrames.preview(modernFrames.exportableSource());
    }

    public void checkModernExportAvailability() throws ArchiveExportException {
        checkModernExportAvailability(null);
    }

    public void checkModernExportAvailability(LegacyExportPreview accepted) throws ArchiveExportException {
        if (importing || db.inTransaction()) throw new ArchiveExportException(ArchiveExportException.Reason.BUSY);
        VaultModernFrames.Readiness readiness;
        try {
            readiness = modernFrames.readiness();
            if (readiness == VaultModernFrames.Readiness.READY) {
                var preview = modernFrames.preview(modernFrames.exportableSource());
                if (!java.util.Objects.equals(preview, accepted)) {
                    throw new ArchiveExportException(ArchiveExportException.Reason.PARTIAL_CONFIRMATION);
                }
            }
        } catch (ArchiveExportException refusal) {
            throw refusal;
        } catch (IOException | GeneralSecurityException failure) {
            var rejected = new ArchiveExportException(ArchiveExportException.Reason.INVALID_EVIDENCE);
            rejected.initCause(failure);
            throw rejected;
        }
        switch (readiness) {
            case READY -> { return; }
            case UNBOUND -> throw new ArchiveExportException(ArchiveExportException.Reason.UNBOUND_SOURCES);
            case DIFFERENT_ACCOUNTS -> throw new ArchiveExportException(ArchiveExportException.Reason.DIFFERENT_ACCOUNTS);
            case MIX_REQUIRED -> throw new ArchiveExportException(ArchiveExportException.Reason.UNSUPPORTED_SOURCE_SET);
            default -> {}
        }
        if (legacyPages.hasImport() || streamed.hasMedia()) {
            LegacyLayoutReader.ExportGap gap;
            try {
                gap = legacyPages.exportGap();
            } catch (IOException | GeneralSecurityException failure) {
                var refused = new ArchiveExportException(ArchiveExportException.Reason.INVALID_EVIDENCE);
                refused.initCause(failure);
                throw refused;
            }
            throw legacyExportRefusal(gap, false);
        }
        if (readiness == VaultModernFrames.Readiness.MISSING) {
            throw new ArchiveExportException(ArchiveExportException.Reason.MISSING_SOURCE_DETAILS);
        }
        try (Cursor old = db.rawQuery("SELECT 1 FROM chats LIMIT 1", null)) {
            if (old.moveToFirst()) throw new ArchiveExportException(ArchiveExportException.Reason.OLD_ARCHIVE);
        }
    }

    public java.util.List<LegacyLayoutReader.Call> callHistory()
            throws IOException, GeneralSecurityException {
        return calls.read();
    }

    private static ArchiveExportException legacyExportRefusal(LegacyLayoutReader.ExportGap gap, boolean refreshed) {
        var reason = refreshed ? ArchiveExportException.Reason.UNSUPPORTED_LEGACY_RECORDS
                : ArchiveExportException.Reason.VIEWER_HISTORY;
        String detail = switch (gap) {
            case MESSAGE_TYPE -> "The backup includes a message type this version cannot export.";
            case MESSAGE_DETAILS -> "The backup includes message details this version cannot export faithfully.";
            case QUOTE -> "This version cannot preserve the backup’s reply targets or quoted media.";
            case GROUP -> "This version cannot preserve the backup’s group information.";
            case IDENTITY -> "The backup’s participant identities could not be verified for export.";
            case CALL -> "This version cannot preserve the backup’s call records.";
            case CAPTURE_LIMIT -> "The backup exceeds this version’s limit for saved export details.";
            case NONE -> null;
        };
        return detail == null ? new ArchiveExportException(reason) : new ArchiveExportException(reason, detail);
    }

    public com.signalarchiver.publish.TreeCandidate writeModernExport(java.nio.file.Path folder,
            char[] recoveryKey, BooleanSupplier cancelled) throws IOException, GeneralSecurityException {
        return writeModernExport(folder, recoveryKey, cancelled, null);
    }

    public com.signalarchiver.publish.TreeCandidate writeModernExport(java.nio.file.Path folder, char[] recoveryKey,
            BooleanSupplier cancelled, LegacyExportPreview accepted) throws IOException, GeneralSecurityException {
        checkModernExportAvailability(accepted);
        String modern = modernFrames.exportableSource();
        if (modern != null) return modernFrames.write(folder, recoveryKey, modern, streamed, cancelled);
        var mixed = modernFrames.mixedProof();
        if (mixed != null) {
            return RichMergedExport.write(folder, recoveryKey, modernFrames, mixed, streamed, cancelled);
        }
        var headers = VaultSourcePublisher.headers(db, crypto);
        var sources = new ArrayList<MergedArchive.Source>();
        ExportEvidence.Selected anchor = null;
        ExportEvidence.ProfileKey legacyProfile = null;
        boolean conflictingProfiles = false;
        for (var header : headers) {
            OfflineSnapshot.check(cancelled);
            var binding = header.binding();
            if (binding == null) throw new ArchiveExportException(ArchiveExportException.Reason.UNVERIFIED_ACCOUNT);
            var batch = VaultSourcePublisher.read(db, crypto, header.format(), header.digest());
            sources.add(new MergedArchive.Source(batch, binding.accountBinding(), binding.legacySelfAci()));
            if (VaultSourcePublisher.MODERN_ONDEVICE_BACKUP.equals(header.format())) {
                var evidence = readRetainedExportEvidence(header.format(), header.digest()).orElseThrow(
                        () -> new ArchiveExportException(ArchiveExportException.Reason.MISSING_MODERN_EVIDENCE));
                if (anchor == null) anchor = evidence;
            } else if (binding.legacyProfileKey() != null) {
                if (legacyProfile != null && !legacyProfile.equals(binding.legacyProfileKey())) conflictingProfiles = true;
                legacyProfile = binding.legacyProfileKey();
            }
        }

        var rows = new ArrayList<OfflineSnapshot.ExportItem>();
        if (anchor != null && sources.size() == 1) {
            var records = sources.get(0).batch().rows();
            for (var item : anchor.items()) {
                rows.add(new OfflineSnapshot.ExportItem(records.get(item.sourceOrder()),
                        item.direction() == ExportEvidence.Direction.OUTGOING));
            }
            rows.sort(java.util.Comparator.comparingLong(row -> exportOrder(row.row())));
            return OfflineSnapshot.write(folder, recoveryKey, anchor, rows, cancelled);
        }

        var items = MergedArchive.exportItems(sources);
        if (items.isEmpty()) throw new ArchiveExportException(ArchiveExportException.Reason.UNSUPPORTED_HISTORY);
        String peer = items.get(0).peerAci();
        if (anchor != null) {
            var bytes = java.nio.ByteBuffer.wrap(anchor.contact().aci().toByteArray());
            if (!peer.equals(new java.util.UUID(bytes.getLong(), bytes.getLong()).toString())) {
                throw new ArchiveExportException(ArchiveExportException.Reason.UNSUPPORTED_HISTORY);
            }
        } else if (conflictingProfiles) {
            throw new ArchiveExportException(ArchiveExportException.Reason.DIFFERENT_PROFILE_KEYS);
        }
        for (var item : items) {
            // Use the same recorded reception time that places this occurrence in the viewer.
            var origin = item.origins().stream().min(java.util.Comparator
                    .comparingLong((MergedArchive.ExportOrigin entry) -> exportOrder(entry.row()))
                    .thenComparing(MergedArchive.ExportOrigin::modern, java.util.Comparator.reverseOrder()))
                    .orElseThrow();
            rows.add(new OfflineSnapshot.ExportItem(origin.row(), origin.outgoing()));
        }
        if (anchor != null) return OfflineSnapshot.write(folder, recoveryKey, anchor, rows, cancelled);

        var owner = java.util.UUID.fromString(items.get(0).origins().get(0).selfAci());
        var contact = java.util.UUID.fromString(peer);
        byte[] contactId = java.nio.ByteBuffer.allocate(16)
                .putLong(contact.getMostSignificantBits()).putLong(contact.getLeastSignificantBits()).array();
        String contactName = null;
        for (var header : headers) {
            if (header.displayNames() != null && header.displayNames().containsKey(peer)) {
                contactName = header.displayNames().get(peer);
                break;
            }
        }
        return OfflineSnapshot.write(folder, recoveryKey, new OfflineSnapshot.WriterAnchor(
                1, 2, 1, okio.ByteString.of(contactId), contactName, legacyProfile, owner), rows, cancelled);
    }

    private static long exportOrder(VaultSourcePublisher.Row row) {
        return row.receivedMillis() > 0 ? row.receivedMillis() : row.sentMillis();
    }

    public boolean importLegacyBackup(InputStream input, String passphrase, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        if (importing) throw new IllegalStateException("Import already in progress");
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        db.beginTransaction();
        importing = true;
        try (Import session = new Import()) {
            checkCancelled(cancelled);
            long lastChatRow = lastRow("SELECT MAX(rowid) FROM chats");
            long lastMessageRow = lastRow("SELECT MAX(seq) FROM messages");
            if (lastChatRow == Long.MAX_VALUE || lastMessageRow == Long.MAX_VALUE) {
                throw new IOException("Archive row order exhausted");
            }
            long backupNumber = VaultV1Migration.sourceCount(db) + 1;
            String namespace = UUID.randomUUID().toString();
            long[] count = {0};
            LegacyPreview.Result result = LegacyPreview.read(new DigestInputStream(input, digest),
                    passphrase, (chat, when, body) -> {
                        checkCancelled(cancelled);
                        // The legacy projection provides only source-local thread IDs.
                        String id = namespace + ":" + chat;
                        String title = "Conversation " + chat;
                        if (backupNumber > 1) title += " · Backup " + backupNumber;
                        try {
                            session.chat(id, title);
                            session.message(id, Long.toString(++count[0]), when, null, body);
                        } catch (GeneralSecurityException e) {
                            throw new IOException("Archive encryption failed", e);
                        }
                    });
            checkCancelled(cancelled);
            if (count[0] == 0) throw new IOException("Backup contains no supported messages");
            boolean added = VaultV1Migration.recordAuthenticatedLegacyImport(
                    db, crypto, digest.digest(), lastChatRow, lastMessageRow,
                    count[0], result.skippedFrames, result.skippedBinary);
            if (added) {
                long[] previous = textOnlyOmissions();
                writeSummary(Math.addExact(previous[0], result.skippedFrames),
                        Math.addExact(previous[1], result.skippedBinary));
                checkCancelled(cancelled);
                db.setTransactionSuccessful();
            }
            if (added) summaryCache = null;
            // Closing rolls back all staged rows when the ciphertext is already known.
            return added;
        }
    }

    private long lastRow(String query) throws IOException {
        try (Cursor cursor = db.rawQuery(query, null)) {
            if (!cursor.moveToFirst()) throw new IOException("Cannot determine archive row range");
            return cursor.isNull(0) ? 0 : cursor.getLong(0);
        }
    }

    private static void checkCancelled(BooleanSupplier cancelled) throws IOException {
        if (cancelled.getAsBoolean() || Thread.currentThread().isInterrupted()) {
            throw new IOException("Import cancelled");
        }
    }

    private void writeSummary(long skippedFrames, long skippedBinary)
            throws IOException, GeneralSecurityException {
        if (skippedFrames < 0 || skippedBinary < 0) {
            throw new IllegalArgumentException("Invalid omission count");
        }
        ContentValues values = new ContentValues();
        values.put("id", 1);
        values.put("payload", encrypted("summary", out -> {
            out.writeLong(skippedFrames);
            out.writeLong(skippedBinary);
        }));
        if (db.update("summary", values, "id=1", null) == 0) {
            db.insertOrThrow("summary", null, values);
        }
    }

    public final class Import implements AutoCloseable {
        private boolean finished;
        private String lastChatId, lastTitle, lastChatToken;
        private final Thread owner = Thread.currentThread();
        private Import() {}
        private void requireOpen() {
            if (finished || !importing || Thread.currentThread() != owner)
                throw new IllegalStateException("Inactive import or incorrect worker");
        }
        public void chat(String id, String title) throws IOException, GeneralSecurityException {
            requireOpen();
            if (id != null && id.equals(lastChatId) && java.util.Objects.equals(title,lastTitle)) return;
            String token = chatToken(id);
            ContentValues values = new ContentValues();
            values.put("payload", encrypted("chat:"+token, out -> { field(out,id); field(out,title); }));
            if (db.update("chats",values,"token=?",new String[]{token}) == 0) {
                values.put("token",token);
                db.insertOrThrow("chats",null,values);
            }
            lastChatId = id;
            lastTitle = title;
            lastChatToken = token;
        }
        public void message(String chatId, String id, long timestampMillis, Boolean outgoing, String body)
                throws IOException, GeneralSecurityException {
            requireOpen();
            String chat = lastChatToken != null && lastChatId.equals(chatId) ? lastChatToken : chatToken(chatId);
            String msg = crypto.token(pack(out->{field(out,"message");field(out,chatId);field(out,id);}));
            ContentValues values = new ContentValues();
            values.put("chat",chat);
            values.put("token",msg);
            values.put("payload",encrypted("msg:"+chat+":"+msg,out->{
                field(out,id); out.writeLong(timestampMillis);
                out.writeByte(outgoing == null ? 0 : outgoing ? 2 : 1); field(out,body);
            }));
            db.insertOrThrow("messages",null,values);
        }
        public void commit() throws IOException, GeneralSecurityException { commit(0,0); }
        public void commit(long skippedFrames,long skippedBinary) throws IOException, GeneralSecurityException {
            requireOpen();
            writeSummary(skippedFrames, skippedBinary);
            VaultV1Migration.recordLegacyImport(db, crypto);

            db.setTransactionSuccessful();
            close();
            summaryCache = null;
            mergedCache = null;
            streamedMergeCache = null;
        }
        @Override public void close() {
            if (finished) return;
            requireOpen();
            try { db.endTransaction(); }
            finally { finished = true; importing = false; }
        }
    }

    public static final class Chat {
        public final String id, title;
        public final String preview;
        public final long lastTimestampMillis;

        Chat(String id,String title) {
            this(id, title, null, 0L);
        }

        Chat(String id,String title,String preview,long lastTimestampMillis) {
            this.id = id;
            this.title = title;
            this.preview = preview;
            this.lastTimestampMillis = lastTimestampMillis;
        }
    }
    public static final class Message {
        public final String id,body;
        public final long timestampMillis;
        public final Boolean outgoing;
        public final String sender, displaySender;
        public final int sourceCount, mediaBytes;
        public final List<AttachmentInfo> attachments;
        Message(String id,long timestampMillis,Boolean outgoing,String body) {
            this(id, timestampMillis, outgoing, body, null, 1, 0, null);
        }
        Message(String id, long timestampMillis, Boolean outgoing, String body,
                String sender, int sourceCount, int mediaBytes, String displaySender) {
            this(id, timestampMillis, outgoing, body, sender, sourceCount, mediaBytes, displaySender, List.of());
        }
        Message(String id, long timestampMillis, Boolean outgoing, String body,
                String sender, int sourceCount, int mediaBytes, String displaySender, List<AttachmentInfo> attachments) {
            this.attachments = attachments;
            this.id = id;
            this.timestampMillis = timestampMillis;
            this.outgoing = outgoing;
            this.body = body;
            this.sender = sender;
            this.displaySender = displaySender;
            this.sourceCount = sourceCount;
            this.mediaBytes = mediaBytes;
        }
    }

    public record AttachmentInfo(String mime, String name, long size) {}
    public record MediaRow(String messageId, List<AttachmentInfo> attachments) {}

    public List<MediaRow> recentMediaRows(String chatId, int offset, int limit)
            throws IOException, GeneralSecurityException {
        checkPage(offset, limit);
        if (LegacyArchivePages.handles(chatId)) return legacyPages.mediaRows(chatId, offset, limit);
        List<MediaRow> rows = new ArrayList<>(limit);
        for (var message : recentMessages(chatId, offset, limit)) {
            rows.add(new MediaRow(message.id, message.attachments));
        }
        return rows;
    }

    public static final class Attachment implements AutoCloseable {
        public final String mime;
        public final byte[] bytes;
        public final MediaDataSource stream;
        public final long size;

        Attachment(String mime, byte[] bytes) {
            this(mime, bytes, null, bytes.length);
        }

        Attachment(String mime, byte[] bytes, MediaDataSource stream, long size) {
            this.mime = mime;
            this.bytes = bytes;
            this.stream = stream;
            this.size = size;
        }

        @Override public void close() {
            if (bytes != null) Arrays.fill(bytes, (byte) 0);
            if (stream != null) {
                try { stream.close(); } catch (IOException ignored) {}
            }
        }
    }

    private VaultStreamMedia.Record streamAttachments(MergedArchive.AttachmentLocator locator)
            throws IOException, GeneralSecurityException {
        if (locator == null || !VaultSourcePublisher.LEGACY_BACKUP.equals(locator.sourceFormat())) {
            return VaultStreamMedia.Record.EMPTY;
        }
        if (hasStreamed == null) hasStreamed = streamed.hasMedia();
        return hasStreamed ? streamed.find(locator.sourceDigest(), locator.messageId())
                : VaultStreamMedia.Record.EMPTY;
    }

    private Message displayMessage(MergedArchive.Item item) throws IOException, GeneralSecurityException {
        List<AttachmentInfo> attachments = new ArrayList<>();
        for (var media : streamAttachments(item.attachmentLocator()).items()) {
            attachments.add(new AttachmentInfo(media.mime(), media.name(), media.size()));
        }
        if (attachments.isEmpty() && item.mediaBytes() > 0) {
            attachments.add(new AttachmentInfo(null, null, item.mediaBytes()));
        }
        return new Message(item.id(), item.timestampMillis(), item.outgoing(), item.body(),
                item.sender(), item.sourceCount(), item.mediaBytes(), item.displaySender(), List.copyOf(attachments));
    }

    public List<Chat> chats(int offset,int limit) throws IOException, GeneralSecurityException {
        checkPage(offset,limit);
        if (legacyPages.hasImport()) return recentChats(offset, limit);
        List<Chat> result = new ArrayList<>(limit);
        List<MergedArchive.Conversation> retained = merged();
        for (int i = offset; i < retained.size() && result.size() < limit; i++) {
            var item = retained.get(i);
            result.add(new Chat("retained:" + item.id(), item.title()));
        }
        if (result.size() == limit) return result;
        try (Cursor rows = db.rawQuery("SELECT token,payload FROM chats ORDER BY rowid LIMIT ? OFFSET ?",
                new String[]{String.valueOf(limit - result.size()),
                        String.valueOf(Math.max(0, offset - retained.size()))})) {
            while (rows.moveToNext()) {
                byte[] bytes = crypto.decrypt("chat:"+rows.getString(0),rows.getBlob(1));
                try (DataInputStream in = reader(bytes)) { result.add(new Chat(field(in),field(in))); }
                finally { Arrays.fill(bytes,(byte)0); }
            }
        }
        return result;
    }
    public List<Message> messages(String chatId,int offset,int limit) throws IOException, GeneralSecurityException {
        checkPage(offset,limit);
        if (StreamedMergedExport.CHAT_ID.equals(chatId)) {
            var plan = streamedMerge();
            return plan == null ? List.of() : plan.messages(offset, limit, false, streamed);
        }
        if (LegacyArchivePages.handles(chatId)) return legacyPages.messages(chatId, offset, limit, false);
        String chat = chatToken(chatId);
        List<Message> result = new ArrayList<>(limit);
        if (chatId.startsWith("retained:")) {
            String id = chatId.substring("retained:".length());
            for (var retained : merged()) {
                if (!id.equals(retained.id())) continue;
                for (int i = offset; i < retained.items().size() && result.size() < limit; i++) {
                    var item = retained.items().get(i);
                    result.add(displayMessage(item));
                }
                return result;
            }
        }
        try (Cursor rows = db.rawQuery("SELECT token,payload FROM messages WHERE chat=? ORDER BY seq LIMIT ? OFFSET ?",
                new String[]{chat, String.valueOf(limit), String.valueOf(offset)})) {
            while (rows.moveToNext()) {
                byte[] bytes = crypto.decrypt("msg:"+chat+":"+rows.getString(0),rows.getBlob(1));
                try (DataInputStream in = reader(bytes)) {
                    String id = field(in);
                    long timestamp = in.readLong();
                    int direction = in.readUnsignedByte();
                    Boolean outgoing = direction == 0 ? null : Boolean.valueOf(direction == 2);
                    result.add(new Message(id,timestamp,outgoing,field(in)));
                } finally { Arrays.fill(bytes,(byte)0); }
            }
        }
        return result;
    }

    public List<Chat> recentChats(int offset,int limit) throws IOException, GeneralSecurityException {
        checkPage(offset, limit);
        List<Chat> summary = chatSummary();
        if (offset >= summary.size()) return new ArrayList<>();
        int count = Math.min(limit, summary.size() - offset);
        return new ArrayList<>(summary.subList(offset, offset + count));
    }

    private List<Chat> chatSummary() throws IOException, GeneralSecurityException {
        if (summaryCache != null) return summaryCache;
        var plan = streamedMerge();
        if (plan != null) {
            summaryCache = List.of(plan.chat());
            return summaryCache;
        }

        List<Chat> result = new ArrayList<>();

        for (var retained : merged()) {
            MergedArchive.Item latest = null;
            for (var item : retained.items()) {
                if (latest == null || item.timestampMillis() >= latest.timestampMillis()) {
                    latest = item;
                }
            }
            result.add(new Chat("retained:" + retained.id(), retained.title(),
                    latest == null ? null : latest.body(),
                    latest == null ? 0L : latest.timestampMillis()));
        }

        try (Cursor rows = db.rawQuery(
                "SELECT c.token,c.payload,m.token,m.payload FROM chats c LEFT JOIN messages m"
                + " ON m.chat=c.token AND m.seq=(SELECT MAX(m2.seq) FROM messages m2 WHERE m2.chat=c.token)"
                + " ORDER BY c.rowid", null)) {
            while (rows.moveToNext()) {
                String chatToken = rows.getString(0);

                byte[] chatBytes = crypto.decrypt("chat:" + chatToken, rows.getBlob(1));
                String id;
                String title;
                try (DataInputStream in = reader(chatBytes)) {
                    id = field(in);
                    title = field(in);
                } finally {
                    Arrays.fill(chatBytes, (byte)0);
                }

                String preview = null;
                long last = 0L;
                if (!rows.isNull(2)) {
                    String messageToken = rows.getString(2);
                    byte[] messageBytes = crypto.decrypt("msg:" + chatToken + ":" + messageToken,
                            rows.getBlob(3));
                    try (DataInputStream in = reader(messageBytes)) {
                        field(in);
                        last = in.readLong();
                        in.readUnsignedByte();
                        preview = field(in);
                    } finally {
                        Arrays.fill(messageBytes, (byte)0);
                    }
                }
                result.add(new Chat(id, title, preview, last));
            }
        }

        legacyPages.summaries(result);
        result.sort((a,b) -> {
            int cmp = Long.compare(b.lastTimestampMillis, a.lastTimestampMillis);
            return cmp != 0 ? cmp : a.id.compareTo(b.id);
        });
        summaryCache = result;
        return summaryCache;
    }

    public List<Message> recentMessages(String chatId,int offset,int limit)
            throws IOException, GeneralSecurityException {
        checkPage(offset, limit);
        if (StreamedMergedExport.CHAT_ID.equals(chatId)) {
            var plan = streamedMerge();
            return plan == null ? List.of() : plan.messages(offset, limit, true, streamed);
        }
        if (LegacyArchivePages.handles(chatId)) return legacyPages.messages(chatId, offset, limit, true);
        String chat = chatToken(chatId);
        List<Message> result = new ArrayList<>(limit);

        if (chatId.startsWith("retained:")) {
            String id = chatId.substring("retained:".length());
            for (var retained : merged()) {
                if (!id.equals(retained.id())) continue;
                var items = retained.items();
                for (int i = offset; i < items.size() && result.size() < limit; i++) {
                    var item = items.get(items.size() - 1 - i);
                    result.add(displayMessage(item));
                }
                return result;
            }
        }

        try (Cursor rows = db.rawQuery(
                "SELECT token,payload FROM messages WHERE chat=? ORDER BY seq DESC LIMIT ? OFFSET ?",
                new String[]{chat, String.valueOf(limit), String.valueOf(offset)})) {
            while (rows.moveToNext()) {
                byte[] bytes = crypto.decrypt("msg:" + chat + ":" + rows.getString(0), rows.getBlob(1));
                try (DataInputStream in = reader(bytes)) {
                    String id = field(in);
                    long timestamp = in.readLong();
                    int direction = in.readUnsignedByte();
                    Boolean outgoing = direction == 0 ? null : Boolean.valueOf(direction == 2);
                    result.add(new Message(id, timestamp, outgoing, field(in)));
                } finally {
                    Arrays.fill(bytes, (byte)0);
                }
            }
        }
        return result;
    }

    public Attachment openAttachment(String chatId,String messageId)
            throws IOException, GeneralSecurityException {
        return openAttachment(chatId, messageId, 0);
    }

    public Attachment openAttachment(String chatId, String messageId, int index)
            throws IOException, GeneralSecurityException {
        if (StreamedMergedExport.CHAT_ID.equals(chatId)) {
            var plan = streamedMerge();
            return plan == null ? null : plan.attachment(messageId, index, streamed);
        }
        if (LegacyArchivePages.handles(chatId)) return legacyPages.openAttachment(chatId, messageId, index);
        if (chatId == null || messageId == null || !chatId.startsWith("retained:")) return null;

        String conversationId = chatId.substring("retained:".length());
        MergedArchive.Item selectedItem = null;
        for (var conversation : merged()) {
            if (!conversationId.equals(conversation.id())) continue;
            for (var item : conversation.items()) {
                if (messageId.equals(item.id())) {
                    selectedItem = item;
                    break;
                }
            }
            break;
        }
        if (selectedItem == null || index < 0) return null;
        MergedArchive.AttachmentLocator locator = selectedItem.attachmentLocator();
        var media = streamAttachments(locator);
        if (!media.items().isEmpty()) {
            if (index >= media.items().size()) return null;
            var item = media.items().get(index);
            return new Attachment(item.mime(), null, streamed.open(media, item), item.size());
        }
        if (locator == null || index != 0 || selectedItem.mediaBytes() <= 0) return null;

        for (var header : VaultSourcePublisher.headers(db, crypto)) {
            if (!header.format().equals(locator.sourceFormat())
                    || !header.digest().equals(locator.sourceDigest())) continue;

            var batch = VaultSourcePublisher.read(db, crypto, header.format(), header.digest());
            VaultSourcePublisher.Row selectedRow = null;
            for (var row : batch.rows()) {
                if (row.conversationId().equals(locator.chatId())
                        && row.sourceRecordId().equals(locator.messageId())) {
                    selectedRow = row;
                    break;
                }
            }
            if (selectedRow == null) return null;

            String mime = selectedRow.attachmentMime();
            byte[] bytes = selectedRow.attachment();
            if (mime == null || bytes == null || bytes.length == 0
                    || bytes.length != selectedItem.mediaBytes()) {
                if (bytes != null) Arrays.fill(bytes, (byte)0);
                return null;
            }
            return new Attachment(mime, bytes);
        }
        return null;
    }

    private String chatToken(String id) throws IOException, GeneralSecurityException {
        return crypto.token(pack(out->{field(out,"chat");field(out,id);}));
    }
    private interface Writer { void write(DataOutputStream out) throws IOException; }
    private static byte[] pack(Writer writer) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(bytes)) { writer.write(out); }
        return bytes.toByteArray();
    }
    private byte[] encrypted(String context, Writer writer) throws IOException, GeneralSecurityException {
        byte[] bytes = pack(writer);
        try { return crypto.encrypt(context,bytes); } finally { Arrays.fill(bytes,(byte)0); }
    }
    private static DataInputStream reader(byte[] bytes) { return new DataInputStream(new ByteArrayInputStream(bytes)); }
    private static void field(DataOutputStream out,String value) throws IOException {
        if (value == null || value.length() > MAX_FIELD) throw new IOException("Invalid archive field length");
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_FIELD) throw new IOException("Unsupported archive field length");
        out.writeInt(bytes.length);
        out.write(bytes);
    }
    private static String field(DataInputStream in) throws IOException {
        int size = in.readInt();
        if (size < 0 || size > MAX_FIELD) throw new IOException("Invalid encrypted record");
        byte[] bytes = new byte[size];
        in.readFully(bytes);
        return new String(bytes,StandardCharsets.UTF_8);
    }
    private static void checkPage(int offset,int limit) {
        if (offset<0 || limit<1 || limit>100) throw new IllegalArgumentException("Invalid page window");
    }
    @Override public void close() {
        streamedMergeCache = null;
        if (importing) throw new IllegalStateException("Close the active import first");
        db.close();
        crypto.close();
    }
}
