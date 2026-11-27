package org.signalarchiver.viewer.store;

import android.database.Cursor;
import com.example.signalarchivereader.backup.LegacyLayoutReader.ExportOmission;
import com.example.signalarchivereader.backup.LegacyLayoutReader.Source;
import android.database.sqlite.SQLiteDatabase;
import com.signalarchiver.publish.TreeCandidate;
import com.example.signalarchivereader.backup.ModernSnapshotKeys;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import org.signal.archive.proto.Frame;

/** Export frames and their encrypted source-local attachment links. */
final class VaultModernFrames {
    private static final String TABLE = "modern_export_frames_v1";
    private static final String DDL = "CREATE TABLE " + TABLE
            + " (source TEXT NOT NULL REFERENCES source_evidence_v4(source_token) ON DELETE CASCADE,"
            + " ordinal INTEGER NOT NULL, payload BLOB NOT NULL, PRIMARY KEY(source,ordinal)) WITHOUT ROWID";
    private final SQLiteDatabase db;
    private final VaultCrypto crypto;

    VaultModernFrames(SQLiteDatabase db, VaultCrypto crypto) throws IOException {
        this.db = db;
        this.crypto = crypto;
        if (!present()) return;
        try (Cursor rows = db.rawQuery("SELECT type,sql FROM sqlite_master WHERE name=?",
                new String[]{TABLE})) {
            if (!rows.moveToFirst() || !"table".equals(rows.getString(0)) || !DDL.equals(rows.getString(1))) {
                throw new IOException("Modern export evidence schema is invalid");
            }
        }
        try (Cursor rows = db.rawQuery("SELECT 1 FROM sqlite_master WHERE type='trigger' AND tbl_name=?",
                new String[]{TABLE})) {
            if (rows.moveToFirst()) throw new IOException("Unexpected modern export evidence trigger");
        }
    }

    private boolean present() {
        try (Cursor rows = db.rawQuery("SELECT 1 FROM sqlite_master WHERE name=?", new String[]{TABLE})) {
            return rows.moveToFirst();
        }
    }

    static final byte REGULAR_ATTACHMENT = 0;
    static final byte QUOTE_THUMBNAIL = 1;
    static final byte OMITTED_THUMBNAIL = 2;
    private static final int ATTACHMENT_ROLES_FLAG = 0x80;

    private static final int PARTIAL_V1_ID = 0x4c455831; // LEX1
    // Keep this version's reason ordering stable. Use a new marker version for different reasons.
    private static final List<ExportOmission> PARTIAL_V1_REASONS = List.of(
            ExportOmission.REACTIONS, ExportOmission.MENTIONS, ExportOmission.GROUP_RECEIPTS,
            ExportOmission.POLLS, ExportOmission.POLL_VOTES, ExportOmission.DIRECTION, ExportOmission.TYPE,
            ExportOmission.DETAILS, ExportOmission.QUOTE, ExportOmission.QUOTED_MEDIA,
            ExportOmission.CALLS, ExportOmission.IDENTITY, ExportOmission.GROUP, ExportOmission.DUPLICATE);
    private static final int PARTIAL_V2_ID = 0x4c455832; // LEX2
    private static final int PARTIAL_MARKER = 45 + Integer.BYTES * PARTIAL_V1_REASONS.size();
    private static final int PARTIAL_V2_MARKER = PARTIAL_MARKER + Integer.BYTES;

    Writer begin(String source) {
        if (!db.inTransaction()) throw new IllegalStateException("Export evidence requires a transaction");
        if (!present()) db.execSQL(DDL);
        return new Writer(source);
    }

    boolean hasFrames(String source) {
        if (!present()) return false;
        try (Cursor rows = db.rawQuery("SELECT 1 FROM " + TABLE + " WHERE source=? LIMIT 1",
                new String[]{source})) {
            return rows.moveToFirst();
        }
    }

    final class Writer implements AutoCloseable {
        private final String source;
        private final android.database.sqlite.SQLiteStatement insert;
        private long next;

        Writer(String source) {
            this.source = source;
            insert = db.compileStatement("INSERT INTO " + TABLE + "(source,ordinal,payload) VALUES(?,?,?)");
            insert.bindString(1, source);
        }

        void add(long ordinal, byte[] bytes) throws IOException {
            if (ordinal != next++) throw new IOException("Export evidence sequence is invalid");
            insert(ordinal, bytes);
        }

        void addLegacy(String record, int attachmentCount, byte[] bytes) throws IOException {
            addLegacy(record, attachmentCount, null, bytes);
        }

        void addLegacy(String record, int attachmentCount, byte[] roles, byte[] bytes) throws IOException {
            byte[] key = record == null ? new byte[0] : record.getBytes(StandardCharsets.US_ASCII);
            if (key.length > 64 || attachmentCount < 0 || attachmentCount > 65535
                    || (roles != null && (key.length == 0 || attachmentCount == 0 || roles.length != attachmentCount))) {
                throw new IOException("Invalid legacy attachment link");
            }
            int length = key.length | (roles == null ? 0 : ATTACHMENT_ROLES_FLAG);
            var header = ByteBuffer.allocate(3 + key.length + (roles == null ? 0 : roles.length) + bytes.length)
                    .put((byte) length).putShort((short) attachmentCount).put(key);
            if (roles != null) header.put(roles);
            byte[] stored = header.put(bytes).array();
            try { add(next, stored); }
            finally { Arrays.fill(stored, (byte) 0); }
        }

        private void insert(long ordinal, byte[] bytes) throws IOException {
            try {
                insert.bindLong(2, ordinal);
                insert.bindBlob(3, crypto.encrypt(domain(source, ordinal), bytes));
                insert.executeInsert();
            } catch (GeneralSecurityException failure) {
                throw new IOException("Could not seal export evidence", failure);
            }
        }

        void finish(byte[] backupId, boolean complete) throws IOException {
            if (complete && backupId != null && backupId.length == 16) {
                finish(backupId, next);
            } else {
                db.execSQL("DELETE FROM " + TABLE + " WHERE source=?", new Object[]{source});
            }
        }

        void finishLegacy(UUID self, byte[] backupId, java.util.Map<ExportOmission, Integer> omissions)
                throws IOException {
            if (!omissions.isEmpty()) {
                boolean edits = omissions.containsKey(ExportOmission.EDITS);
                var known = java.util.EnumSet.copyOf(PARTIAL_V1_REASONS);
                known.add(ExportOmission.EDITS);
                var marker = ByteBuffer.allocate(edits ? PARTIAL_V2_MARKER : PARTIAL_MARKER).putLong(self.getMostSignificantBits())
                        .putLong(self.getLeastSignificantBits()).putLong(-next);
                if (backupId != null) {
                    if (backupId.length != 16) throw new IOException("Invalid legacy binding length");
                    marker.put(backupId).put((byte) 1);
                } else marker.position(41);
                if (!known.containsAll(omissions.keySet())) throw new IOException("Unsupported legacy omission reason");
                marker.putInt(edits ? PARTIAL_V2_ID : PARTIAL_V1_ID);
                for (var reason : PARTIAL_V1_REASONS) marker.putInt(omissions.getOrDefault(reason, 0));
                if (edits) marker.putInt(omissions.get(ExportOmission.EDITS));
                try { insert(-1, marker.array()); }
                finally { Arrays.fill(marker.array(), (byte) 0); }
                return;
            }
            byte[] owner = ByteBuffer.allocate(16).putLong(self.getMostSignificantBits())
                    .putLong(self.getLeastSignificantBits()).array();
            if (backupId == null) {
                finish(owner, -next);
            } else {
                if (backupId.length != 16) throw new IOException("Invalid legacy binding length");
                byte[] marker = ByteBuffer.allocate(40).put(owner).putLong(-next).put(backupId).array();
                try { insert(-1, marker); }
                finally { Arrays.fill(marker, (byte) 0); }
            }
        }

        private void finish(byte[] identity, long count) throws IOException {
            byte[] marker = ByteBuffer.allocate(24).put(identity).putLong(count).array();
            try { insert(-1, marker); }
            finally { Arrays.fill(marker, (byte) 0); }
        }

        @Override public void close() { insert.close(); }
    }

    String exportableSource() {
        if (!present()) return null;
        try (Cursor rows = db.rawQuery("SELECT source FROM " + TABLE + " WHERE ordinal=-1"
                + " AND (SELECT count(*) FROM source_evidence_v4)=1"
                + " AND source IN (SELECT source_token FROM source_evidence_v4)"
                + " AND NOT EXISTS(SELECT 1 FROM source_v3)"
                + " AND NOT EXISTS(SELECT 1 FROM chats) AND NOT EXISTS(SELECT 1 FROM summary)", null)) {
            return rows.moveToFirst() ? rows.getString(0) : null;
        }
    }

    record Proof(String source, UUID legacyOwner, byte[] backupId, long frameCount,
                 Vault.LegacyExportPreview preview) {}
    record MixedProof(Proof legacy, Proof modern) {}
    record NativeFrame(long ordinal, String record, int attachmentCount, byte[] attachmentRoles, byte[] data) {
        NativeFrame(long ordinal, String record, int attachmentCount, byte[] data) {
            this(ordinal, record, attachmentCount, null, data);
        }
    }
    enum Readiness { RETAINED_ROUTE, READY, MISSING, MIX_REQUIRED, UNBOUND, DIFFERENT_ACCOUNTS }
    interface FrameVisitor {
        void accept(NativeFrame frame) throws IOException, GeneralSecurityException;
    }

    Readiness readiness() throws IOException, GeneralSecurityException {
        if (hasRows("source_v3") || hasRows("chats") || hasRows("summary")) return Readiness.RETAINED_ROUTE;
        var sources = new ArrayList<String>();
        try (Cursor rows = db.rawQuery("SELECT source_token FROM source_evidence_v4 LIMIT 3", null)) {
            while (rows.moveToNext()) sources.add(rows.getString(0));
        }
        if (sources.isEmpty()) return Readiness.RETAINED_ROUTE;
        if (sources.size() > 2) return Readiness.MIX_REQUIRED;
        if (!present()) return Readiness.MISSING;
        var proofs = new ArrayList<Proof>();
        for (String source : sources) {
            try (Cursor rows = db.rawQuery("SELECT payload FROM " + TABLE + " WHERE source=? AND ordinal=-1",
                    new String[]{source})) {
                if (!rows.moveToFirst()) continue;
                byte[] clear = crypto.decrypt(domain(source, -1), rows.getBlob(0));
                try {
                    Proof proof = proof(source, clear);
                    checkSequence(proof);
                    proofs.add(proof);
                } finally {
                    Arrays.fill(clear, (byte) 0);
                }
            }
        }
        if (proofs.size() != sources.size()) return Readiness.MISSING;
        if (proofs.size() == 1) return Readiness.READY;
        Proof first = proofs.get(0), second = proofs.get(1);
        if (first.preview() != null || second.preview() != null) return Readiness.MIX_REQUIRED;
        if ((first.legacyOwner() == null) == (second.legacyOwner() == null)) return Readiness.MIX_REQUIRED;
        if (first.backupId() == null || second.backupId() == null) return Readiness.UNBOUND;
        return java.security.MessageDigest.isEqual(first.backupId(), second.backupId())
                ? Readiness.READY : Readiness.DIFFERENT_ACCOUNTS;
    }

    private boolean hasRows(String table) {
        try (Cursor rows = db.rawQuery("SELECT 1 FROM " + table + " LIMIT 1", null)) {
            return rows.moveToFirst();
        }
    }

    private void checkSequence(Proof proof) throws IOException {
        try (Cursor rows = db.rawQuery("SELECT count(*),min(ordinal),max(ordinal),"
                + "sum(CASE WHEN typeof(ordinal)='integer' THEN 0 ELSE 1 END)"
                + " FROM " + TABLE + " WHERE source=?", new String[]{proof.source()})) {
            if (proof.frameCount() < 2 || !rows.moveToFirst() || rows.getLong(0) - 1 != proof.frameCount()
                    || rows.getLong(1) != -1 || rows.getLong(2) != proof.frameCount() - 1 || rows.getLong(3) != 0) {
                throw new IOException("Incomplete export frame sequence");
            }
        }
    }

    MixedProof mixedProof() throws IOException, GeneralSecurityException {
        if (!present()) return null;
        try (Cursor rows = db.rawQuery("SELECT source,payload FROM " + TABLE + " WHERE ordinal=-1"
                + " AND (SELECT count(*) FROM source_evidence_v4)=2"
                + " AND source IN (SELECT source_token FROM source_evidence_v4)"
                + " AND NOT EXISTS(SELECT 1 FROM source_v3)"
                + " AND NOT EXISTS(SELECT 1 FROM chats) AND NOT EXISTS(SELECT 1 FROM summary)", null)) {
            var list = new ArrayList<Proof>(2);
            while (rows.moveToNext()) {
                byte[] clear = crypto.decrypt(domain(rows.getString(0), -1), rows.getBlob(1));
                try {
                    list.add(proof(rows.getString(0), clear));
                } finally { Arrays.fill(clear, (byte) 0); }
            }
            if (list.size() != 2) return null;
            Proof legacy = list.get(0).legacyOwner() == null ? list.get(1) : list.get(0);
            Proof modern = legacy == list.get(0) ? list.get(1) : list.get(0);
            if (legacy.preview() != null || modern.preview() != null
                    || legacy.legacyOwner() == null || modern.legacyOwner() != null || legacy.backupId() == null
                    || !java.security.MessageDigest.isEqual(legacy.backupId(), modern.backupId())) return null;
            return new MixedProof(legacy, modern);
        }
    }

    static Proof proof(String source, byte[] marker) throws IOException {
        if (marker.length != 24 && marker.length != 40 && marker.length != PARTIAL_MARKER && marker.length != PARTIAL_V2_MARKER) {
            throw new IOException("Invalid export proof size");
        }
        var proof = ByteBuffer.wrap(marker);
        long count = proof.getLong(16);
        if (count == 0 || count == Long.MIN_VALUE || (count > 0 && marker.length != 24)) {
            throw new IOException("Invalid frame count");
        }
        if (count > 0) return new Proof(source, null, Arrays.copyOf(marker, 16), count, null);
        var owner = new UUID(proof.getLong(), proof.getLong());
        boolean edits = marker.length == PARTIAL_V2_MARKER;
        if (!edits && marker.length != PARTIAL_MARKER) {
            return new Proof(source, owner, marker.length == 40 ? Arrays.copyOfRange(marker, 24, 40) : null,
                    -count, null);
        }
        int flags = proof.get(40) & 0xff;
        if (flags > 1) throw new IOException("Invalid legacy export flags");
        proof.position(41);
        if (proof.getInt() != (edits ? PARTIAL_V2_ID : PARTIAL_V1_ID)) {
            throw new IOException("Invalid legacy omission proof version");
        }
        var omissions = new java.util.EnumMap<ExportOmission,
                Integer>(ExportOmission.class);
        for (var reason : PARTIAL_V1_REASONS) {
            int omitted = proof.getInt();
            if (omitted < 0 || omitted > 20_000_000) throw new IOException("Invalid legacy omission count");
            if (omitted > 0) omissions.put(reason, omitted);
        }
        if (edits) {
            int omitted = proof.getInt();
            if (omitted <= 0 || omitted > 20_000_000) throw new IOException("Invalid legacy edit omission count");
            omissions.put(ExportOmission.EDITS, omitted);
        }
        if (omissions.isEmpty()) throw new IOException("Missing legacy omission evidence");
        return new Proof(source, owner, flags == 1 ? Arrays.copyOfRange(marker, 24, 40) : null, -count,
                new Vault.LegacyExportPreview(source, omissions));
    }

    Vault.LegacyExportPreview preview(String source) throws IOException, GeneralSecurityException {
        return source == null ? null : verifiedProof(source).preview();
    }

    Proof verifiedProof(String source) throws IOException, GeneralSecurityException {
        try (Cursor row = db.rawQuery("SELECT payload FROM " + TABLE + " WHERE source=? AND ordinal=-1",
                new String[]{source})) {
            if (!row.moveToFirst()) throw new IOException("Missing legacy export evidence");
            byte[] clear = crypto.decrypt(domain(source, -1), row.getBlob(0));
            try {
                Proof proof = proof(source, clear);
                checkSequence(proof);
                return proof;
            } finally { Arrays.fill(clear, (byte) 0); }
        }
    }

    // Only a changed result is committed by the caller.
    Vault.LegacyExportRebuildResult rebuildLegacy(String source, Source decoded,
                                                 LegacyExportStage export, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        if (!db.inTransaction()) throw new IllegalStateException("Rebuild requires a transaction");
        if (!source.equals(exportableSource())) {
            throw new ArchiveExportException(ArchiveExportException.Reason.UNMATCHED_LEGACY_SOURCE);
        }
        var old = verifiedProof(source);
        if (old.legacyOwner() == null || old.preview() == null || !old.preview().rebuildEligible()) {
            return rebuildResult(false, "There are no eligible saved omissions to rebuild.", old.preview(), null, export);
        }
        try (var retained = new LegacyExportRetention(db, crypto)) {
            retained.remember(this, old, cancelled);
            db.delete(TABLE, "source=?", new String[]{source});
            try (var writer = begin(source)) {
                if (!export.capture(decoded, writer)) {
                    return rebuildResult(false, "The scan could not produce replacement export details.",
                            old.preview(), null, export);
                }
            }
            var candidate = verifiedProof(source);
            String refusal;
            if (!old.legacyOwner().equals(candidate.legacyOwner())
                    || !Arrays.equals(old.backupId(), candidate.backupId())) {
                refusal = "The replacement account binding differs from the saved export.";
            } else {
                refusal = old.preview().rebuildCountRefusal(candidate.preview());
                if (refusal == null && !retained.preserves(this, candidate, cancelled)) {
                    refusal = "The replacement would change previously exportable records.";
                }
            }
            return rebuildResult(refusal == null, refusal == null ? "Rebuild applied." : refusal,
                    old.preview(), candidate, export);
        }
    }

    private static Vault.LegacyExportRebuildResult rebuildResult(boolean changed, String outcome,
                                                                 Vault.LegacyExportPreview saved, Proof candidate,
                                                                 LegacyExportStage export) {
        var report = new StringBuilder("Legacy export rebuild report\n");
        report.append(outcome).append('\n');
        if (candidate != null) {
            report.append('\n').append(saved.rebuildComparison(candidate.preview()));
        } else if (saved != null) {
            report.append("\nSaved omissions\n").append(saved.description());
        }
        export.appendMessageDiagnostic(report);
        export.appendQuoteDiagnostic(report);
        export.appendCallDiagnostic(report);
        return new Vault.LegacyExportRebuildResult(changed, report.toString());
    }

    TreeCandidate write(Path folder, char[] recoveryKey, String source, VaultStreamMedia media,
                        BooleanSupplier cancelled) throws IOException, GeneralSecurityException {
        byte[] marker;
        try (Cursor header = db.rawQuery("SELECT payload FROM " + TABLE + " WHERE source=? AND ordinal=-1",
                new String[]{source})) {
            if (!header.moveToFirst()) throw new IOException("Missing modern source proof");
            marker = crypto.decrypt(domain(source, -1), header.getBlob(0));
        }
        byte[] id = null;
        try {
            Proof proof = proof(source, marker);
            id = proof.legacyOwner() != null ? ModernSnapshotKeys.backupIdForOwner(recoveryKey, proof.legacyOwner())
                    : proof.backupId();
            return OfflineSnapshot.writeRetained(folder, recoveryKey, id, (out, shared, mediaNames) ->
                    scan(proof, cancelled, nativeFrame -> {
                if (nativeFrame.ordinal() == 0) {
                    LocalBackupMain.frame(out, OfflineSnapshot.withMediaRootKey(nativeFrame.data()));
                } else {
                    var frame = Frame.ADAPTER.decode(nativeFrame.data());
                    var rewritten = materialize(proof, nativeFrame, frame, media, shared, mediaNames, cancelled);
                    LocalBackupMain.frame(out, OfflineSnapshot.normalizeFrameForExport(rewritten).encode());
                }
            }), cancelled);
        } finally {
            if (id != null) Arrays.fill(id, (byte) 0);
            Arrays.fill(marker, (byte) 0);
        }
    }

    MixedExportSpool openMixedExportSpool(boolean modernFirst) {
        return new MixedExportSpool(db, crypto, modernFirst);
    }

    void scan(Proof proof, BooleanSupplier cancelled, FrameVisitor visitor)
            throws IOException, GeneralSecurityException {
        String source = proof.source();
        long expected = 0;
        try (Cursor rows = db.rawQuery("SELECT ordinal,payload FROM " + TABLE
                + " WHERE source=? AND ordinal>=0 ORDER BY ordinal", new String[]{source})) {
            while (rows.moveToNext()) {
                OfflineSnapshot.check(cancelled);
                long ordinal = rows.getLong(0);
                if (ordinal != expected++ || ordinal >= proof.frameCount()) throw new IOException("Invalid frame sequence");
                visitFrame(proof, ordinal, rows.getBlob(1), visitor);
            }
        }
        if (expected <= 1 || expected != proof.frameCount()) throw new IOException("Missing archived export frames");
    }

    void readFrame(Proof proof, long ordinal, FrameVisitor visitor) throws IOException, GeneralSecurityException {
        if (ordinal < 0 || ordinal >= proof.frameCount()) throw new IOException("Invalid archived frame number");
        try (Cursor row = db.rawQuery("SELECT payload FROM " + TABLE + " WHERE source=? AND ordinal=?",
                new String[]{proof.source(), Long.toString(ordinal)})) {
            if (!row.moveToFirst()) throw new IOException("Missing archived frame");
            visitFrame(proof, ordinal, row.getBlob(0), visitor);
        }
    }

    private void visitFrame(Proof proof, long ordinal, byte[] sealed, FrameVisitor visitor)
            throws IOException, GeneralSecurityException {
        byte[] clear = crypto.decrypt(domain(proof.source(), ordinal), sealed);
        NativeFrame frame = null;
        try {
            frame = proof.legacyOwner() == null ? new NativeFrame(ordinal, null, 0, clear) : unpackLegacy(ordinal, clear);
            visitor.accept(frame);
        } finally {
            if (frame != null && frame.data() != clear) Arrays.fill(frame.data(), (byte) 0);
            Arrays.fill(clear, (byte) 0);
        }
    }

    private static NativeFrame unpackLegacy(long ordinal, byte[] clear) throws IOException {
        if (clear.length < 4) throw new IOException("Invalid legacy export frame");
        int length = clear[0] & 0x7f;
        boolean explicitRoles = (clear[0] & ATTACHMENT_ROLES_FLAG) != 0;
        int count = Short.toUnsignedInt(ByteBuffer.wrap(clear).getShort(1));
        int dataOffset = 3 + length + (explicitRoles ? count : 0);
        if (length > 64 || dataOffset >= clear.length || (length == 0 && count != 0)
                || (ordinal == 0 && length != 0) || (explicitRoles && (length == 0 || count == 0))) {
            throw new IOException("Invalid legacy frame link");
        }
        byte[] roles = explicitRoles ? Arrays.copyOfRange(clear, 3 + length, dataOffset) : null;
        if (roles != null) {
            for (byte role : roles) {
                if (role < REGULAR_ATTACHMENT || role > OMITTED_THUMBNAIL) {
                    throw new IOException("Invalid legacy attachment role");
                }
            }
        }
        return new NativeFrame(ordinal, length == 0 ? null : new String(clear, 3, length, StandardCharsets.US_ASCII),
                count, roles, Arrays.copyOfRange(clear, dataOffset, clear.length));
    }

    static Frame materialize(Proof proof, NativeFrame nativeFrame, Frame frame, VaultStreamMedia media,
                              Path shared, List<String> names, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        if (proof.legacyOwner() == null) {
            return OfflineSnapshot.rewriteRetainedFrame(frame, proof.source(), nativeFrame.ordinal(),
                    media, shared, names, cancelled);
        }
        if (nativeFrame.record() == null) return frame;
        var record = media.findBySource(proof.source(), nativeFrame.record());
        if (record.items().size() != nativeFrame.attachmentCount()) throw new IOException("Archived legacy media count differs");
        byte[] roles = nativeFrame.attachmentRoles();
        if (roles == null) return OfflineSnapshot.attachLegacyMedia(frame, record, media, shared, names, cancelled);
        var regular = new ArrayList<VaultStreamMedia.Item>();
        var thumbnails = new ArrayList<VaultStreamMedia.Item>();
        for (int i = 0; i < roles.length; i++) {
            switch (roles[i]) {
                case REGULAR_ATTACHMENT -> regular.add(record.items().get(i));
                case QUOTE_THUMBNAIL -> thumbnails.add(record.items().get(i));
                case OMITTED_THUMBNAIL -> { }
                default -> throw new IOException("Invalid legacy attachment role");
            }
        }
        var regularRecord = new VaultStreamMedia.Record(record.source(), regular);
        var thumbnailRecord = new VaultStreamMedia.Record(record.source(), thumbnails);
        frame = OfflineSnapshot.attachLegacyMedia(frame, regularRecord, media, shared, names, cancelled);
        return OfflineSnapshot.attachLegacyQuoteThumbnails(frame, thumbnailRecord, media, shared, names, cancelled);
    }

    private static String domain(String source, long ordinal) {
        return "modern-export-frame:v1:" + source + ":" + ordinal;
    }
}
