package org.signalarchiver.viewer.store;

import android.content.ContentValues;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.media.MediaDataSource;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;
import java.util.function.BooleanSupplier;
import com.example.signalarchivereader.backup.LegacyLayoutReader;

/** V4 stores each authenticated chunk under a source, object and index-specific domain. */
final class VaultStreamMedia {
    static final int CHUNK_SIZE = 64 * 1024;
    private static final int MAX_LINKS = 4096;
    private static final String SOURCE = "source_evidence_v4";
    private static final String CATALOG = "catalog_evidence_v4";
    private static final String RECORD = "record_evidence_v4";
    private static final String OBJECT = "media_object_v4";
    private static final String CHUNK = "media_chunk_v4";
    private final SQLiteDatabase db;
    private final VaultCrypto crypto;

    VaultStreamMedia(SQLiteDatabase db, VaultCrypto crypto) {
        this.db = db;
        this.crypto = crypto;
    }

    record Item(String token, String mime, String name, long size, String sha256) {}
    record Record(String source, List<Item> items) {
        static final Record EMPTY = new Record(null, List.of());
    }

    final class Staging {
        private final String source = UUID.randomUUID().toString().replace("-", "")
                + UUID.randomUUID().toString().replace("-", "");
        private final BooleanSupplier cancelled;
        private final Map<String, String> digests = new HashMap<>();

        Staging(BooleanSupplier cancelled) throws GeneralSecurityException, IOException {
            if (!db.inTransaction()) throw new IllegalStateException("Media import requires a transaction");
            this.cancelled = cancelled;
            ContentValues values = values(source);
            values.put("record_count", 0);
            values.put("sealed_payload", seal("source", source, new byte[]{0}));
            db.insertOrThrow(SOURCE, null, values);
        }

        String sourceToken() { return source; }

        OutputStream sink(long row, long id, long size) throws IOException {
            if (size <= 0 || size > (2L << 30)) throw new IOException("Invalid encrypted media size");
            String key;
            try {
                key = mediaKey(source, row, id);
                ContentValues value = values(source);
                value.put("media_token", key);
                value.put("sealed_manifest", seal("object", source + ":" + key, new byte[]{0}));
                db.insertOrThrow(OBJECT, null, value);
            } catch (GeneralSecurityException e) {
                throw new IOException("Cannot seal attachment", e);
            }
            try {
                return new ChunkWriter(source, key, size, cancelled, MessageDigest.getInstance("SHA-256"),
                        hash -> digests.put(key, hash));
            } catch (NoSuchAlgorithmException e) {
                throw new IOException("Missing attachment digest algorithm", e);
            }
        }

        /** Claim the verified identity and publish links; a duplicate leaves staging uncommitted. */
        boolean finish(LegacyLayoutReader.Source decoded) throws IOException, GeneralSecurityException {
            String identity = identity(decoded.digest());
            try (Cursor existing = db.rawQuery("SELECT 1 FROM " + SOURCE
                    + " WHERE candidate_identity_token=?", new String[]{identity})) {
                if (existing.moveToFirst()) return false;
            }
            Map<String,List<Item>> links = new LinkedHashMap<>();
            for (var part : decoded.media()) {
                check(cancelled);
                String key = mediaKey(source, part.row(), part.frameId());
                String hash = digests.remove(key);
                if (hash == null) throw new IOException("Attachment digest is missing");
                Item item = new Item(key, part.mime(), part.name(), part.size(), hash);
                List<Item> items = links.computeIfAbsent(part.parent(), ignored -> new ArrayList<>());
                if (items.size() == MAX_LINKS) throw new IOException("Too many attachments on one message");
                items.add(item);
                var update = new ContentValues();
                update.put("sealed_manifest", seal("object", source + ":" + key, encode(List.of(item))));
                updateOne(OBJECT, update, "source_token=? AND media_token=?", source, key);
            }
            for (var entry : links.entrySet()) {
                check(cancelled);
                String record = token("record:" + source + ":" + entry.getKey());
                String catalog = token("catalog:" + source + ":" + entry.getKey());
                ContentValues catalogValues = values(source);
                catalogValues.put("catalog_token", catalog);
                catalogValues.put("sealed_payload", seal("catalog", source + ":" + catalog,
                        entry.getKey().getBytes(StandardCharsets.UTF_8)));
                db.insertOrThrow(CATALOG, null, catalogValues);

                ContentValues recordValues = values(source);
                recordValues.put("record_token", record);
                recordValues.put("catalog_token", catalog);
                recordValues.put("sealed_payload", seal("record", source + ":" + record, encode(entry.getValue())));
                db.insertOrThrow(RECORD, null, recordValues);
            }
            var update = new ContentValues();
            update.put("record_count", links.size());
            update.put("candidate_identity_token", identity);
            update.put("sealed_payload", seal("source", source + ":" + identity, new byte[]{1}));
            updateOne(SOURCE, update, "source_token=?", source);
            return true;
        }
    }

    Record find(String digest, String recordId) throws IOException, GeneralSecurityException {
        String source = verifiedSource(digest);
        return source == null ? Record.EMPTY : findBySource(source, recordId);
    }

    String verifiedSource(String digest) throws IOException, GeneralSecurityException {
        String identity = identity(digest);
        String source;
        try (Cursor r = db.rawQuery("SELECT source_token,sealed_payload FROM " + SOURCE
                + " WHERE candidate_identity_token=?", new String[]{identity})) {
            if (!r.moveToFirst()) return null;
            source = r.getString(0);
            byte[] mark = crypto.decrypt(domain("source", source + ":" + identity), r.getBlob(1));
            try {
                if (mark.length != 1 || mark[0] != 1) throw new IOException("Invalid media source");
            } finally { Arrays.fill(mark, (byte) 0); }
        }
        return source;
    }

    Record findBySource(String source, String recordId) throws IOException, GeneralSecurityException {
        String key = token("record:" + source + ":" + recordId);
        try (Cursor r = db.rawQuery("SELECT sealed_payload FROM " + RECORD
                + " WHERE source_token=? AND record_token=?", new String[]{source, key})) {
            if (!r.moveToFirst()) return Record.EMPTY;
            return new Record(source, decode(crypto.decrypt(domain("record", source + ":" + key), r.getBlob(0))));
        }
    }

    boolean hasMedia() {
        try (Cursor r = db.rawQuery("SELECT 1 FROM " + SOURCE
                + " WHERE candidate_identity_token IS NOT NULL AND record_count > 0 LIMIT 1", null)) {
            return r.moveToFirst();
        }
    }

    MediaDataSource open(Record record, Item item) throws IOException, GeneralSecurityException {
        String source = record.source;
        try (Cursor r = db.rawQuery("SELECT sealed_manifest FROM " + OBJECT
                + " WHERE source_token=? AND media_token=?", new String[]{source, item.token})) {
            if (!r.moveToFirst()) throw new IOException("Archived attachment missing");
            var saved = decode(crypto.decrypt(domain("object", source + ":" + item.token), r.getBlob(0)));
            if (!saved.equals(List.of(item))) throw new IOException("Attachment manifest mismatch");
        }
        return new ChunkReader(source, item);
    }

    InputStream openStream(Record record, Item item) throws IOException, GeneralSecurityException {
        MediaDataSource chunks = open(record, item);
        return new InputStream() {
            private final byte[] one = new byte[1];
            private long position;

            @Override public int read() throws IOException {
                return read(one, 0, 1) == -1 ? -1 : one[0] & 0xff;
            }

            @Override public int read(byte[] target, int offset, int count) throws IOException {
                int read = chunks.readAt(position, target, offset, count);
                if (read > 0) position += read;
                return read;
            }

            @Override public void close() throws IOException {
                Arrays.fill(one, (byte) 0);
                chunks.close();
            }
        };
    }

    private final class ChunkWriter extends OutputStream {
        private final String source, object;
        private final long size;
        private final BooleanSupplier cancelled;
        private final MessageDigest digest;
        private final java.util.function.Consumer<String> publishDigest;
        private final byte[] pending = new byte[CHUNK_SIZE];
        private long written;
        private int used, index;
        private boolean closed;

        ChunkWriter(String source, String object, long size, BooleanSupplier cancelled,
                    MessageDigest digest, java.util.function.Consumer<String> publishDigest) {
            this.source = source;
            this.object = object;
            this.size = size;
            this.cancelled = cancelled;
            this.digest = digest;
            this.publishDigest = publishDigest;
        }
        @Override public void write(int value) throws IOException {
            write(new byte[]{(byte) value}, 0, 1);
        }
        @Override public void write(byte[] bytes, int off, int len) throws IOException {
            bounds(bytes.length, off, len);
            if (closed || len > size - written) throw new IOException("Attachment length mismatch");
            digest.update(bytes, off, len);
            while (len > 0) {
                int n = Math.min(len, pending.length - used);
                System.arraycopy(bytes, off, pending, used, n);
                used += n;
                written += n;
                off += n;
                len -= n;
                if (used == pending.length) flushChunk();
            }
        }
        private void flushChunk() throws IOException {
            check(cancelled);
            byte[] plain = used == pending.length ? pending : Arrays.copyOf(pending, used);
            try {
                ContentValues fields = values(source);
                fields.put("media_token", object);
                fields.put("chunk_no", index);
                fields.put("sealed_chunk", seal("chunk", source + ":" + object + ":" + index, plain));
                db.insertOrThrow(CHUNK, null, fields);
                index++;
                used = 0;
            } catch (GeneralSecurityException e) {
                throw new IOException("Cannot seal attachment chunk", e);
            } finally {
                Arrays.fill(plain, (byte) 0);
                Arrays.fill(pending, (byte) 0);
            }
        }
        @Override public void close() throws IOException {
            if (closed) return;
            closed = true;
            try {
                if (written != size) throw new IOException("Attachment ended early");
                if (used > 0) flushChunk();
                publishDigest.accept(okio.ByteString.of(digest.digest()).hex());
            } finally { Arrays.fill(pending, (byte) 0); }
        }
    }

    private final class ChunkReader extends MediaDataSource {
        private final String source;
        private final Item item;
        private byte[] chunk;
        private int cachedIndex = -1;
        private boolean closed;

        ChunkReader(String source, Item item) {
            this.source = source;
            this.item = item;
        }
        @Override public synchronized long getSize() throws IOException {
            if (closed) throw new IOException("Attachment closed");
            return item.size;
        }
        @Override public synchronized int readAt(long position, byte[] bytes, int off, int count)
                throws IOException {
            bounds(bytes.length, off, count);
            if (closed || position < 0) throw new IOException("Invalid attachment position");
            if (count == 0) return 0;
            if (position >= item.size) return -1;
            int total = (int) Math.min(count, item.size - position);
            for (int copied = 0; copied < total;) {
                long at = position + copied;
                int index = (int) (at / CHUNK_SIZE);
                int start = (int) (at % CHUNK_SIZE);
                if (index != cachedIndex) readChunk(index);
                int n = Math.min(total - copied, chunk.length - start);
                System.arraycopy(chunk, start, bytes, off + copied, n);
                copied += n;
            }
            return total;
        }
        private void readChunk(int index) throws IOException {
            clear();
            try (Cursor r = db.rawQuery("SELECT sealed_chunk FROM " + CHUNK
                    + " WHERE source_token=? AND media_token=? AND chunk_no=?",
                    new String[]{source, item.token, Integer.toString(index)})) {
                if (!r.moveToFirst()) throw new IOException("Archived attachment chunk missing");
                chunk = crypto.decrypt(domain("chunk", source + ":" + item.token + ":" + index), r.getBlob(0));
                int expected = (int) Math.min(CHUNK_SIZE, item.size - (long) index * CHUNK_SIZE);
                if (chunk.length != expected) {
                    clear();
                    throw new IOException("Archived attachment chunk has the wrong length");
                }
                cachedIndex = index;
            } catch (GeneralSecurityException e) {
                throw new IOException("Archived attachment chunk failed verification", e);
            }
        }
        private void clear() {
            if (chunk != null) Arrays.fill(chunk, (byte) 0);
            chunk = null;
            cachedIndex = -1;
        }
        @Override public synchronized void close() {
            closed = true;
            clear();
        }
    }

    private static void bounds(int size, int offset, int count) {
        if (offset < 0 || count < 0 || offset > size - count) throw new IndexOutOfBoundsException();
    }

    private String identity(String digest) throws GeneralSecurityException {
        return token("identity:" + digest);
    }
    private String mediaKey(String source, long row, long id) throws GeneralSecurityException {
        return token("object:" + source + ":" + row + ":" + id);
    }
    private String token(String key) throws GeneralSecurityException {
        return crypto.token(("legacy-media:v1:" + key).getBytes(StandardCharsets.US_ASCII));
    }
    private static String domain(String kind, String key) { return "legacy-media:v1:" + kind + ":" + key; }

    private byte[] seal(String kind, String key, byte[] plain) throws GeneralSecurityException {
        try { return crypto.encrypt(domain(kind, key), plain); }
        finally { Arrays.fill(plain, (byte) 0); }
    }
    private static ContentValues values(String source) {
        ContentValues fields = new ContentValues();
        fields.put("source_token", source);
        return fields;
    }
    private void updateOne(String table, ContentValues values, String clause, String... args) throws IOException {
        if (db.update(table, values, clause, args) != 1) throw new IOException("Staged media record missing");
    }
    private static void check(BooleanSupplier cancelled) throws IOException {
        if (cancelled.getAsBoolean()) throw new IOException("Import cancelled");
    }
    private static byte[] encode(List<Item> items) throws IOException {
        var bytes = new ByteArrayOutputStream();
        try (var out = new DataOutputStream(bytes)) {
            out.writeInt(-items.size());
            for (Item item : items) {
                out.writeUTF(item.token);
                out.writeUTF(item.mime);
                out.writeUTF(item.name == null ? "" : item.name);
                out.writeLong(item.size);
                out.writeUTF(item.sha256);
            }
        }
        if (bytes.size() > 1024 * 1024) throw new IOException("Attachment metadata exceeds its bound");
        return bytes.toByteArray();
    }
    private static List<Item> decode(byte[] bytes) throws IOException {
        try (var in = new DataInputStream(new ByteArrayInputStream(bytes))) {
            int size = in.readInt();
            boolean hasDigest = size < 0;
            if (hasDigest) size = -size;
            if (size <= 0 || size > MAX_LINKS) throw new IOException("Invalid attachment link count");
            List<Item> items = new ArrayList<>(size);
            for (int n = 0; n < size; n++) {
                String token = in.readUTF(), mime = in.readUTF(), label = in.readUTF();
                long length = in.readLong();
                String hash = hasDigest ? in.readUTF() : null;
                if (!token.matches("[0-9a-f]{64}") || length <= 0 || length > (2L << 30)) {
                    throw new IOException("Invalid attachment link");
                }
                if (hash != null && !hash.matches("[0-9a-f]{64}")) throw new IOException("Invalid attachment digest");
                items.add(new Item(token, mime, label.isEmpty() ? null : label, length, hash));
            }
            if (in.read() != -1) throw new IOException("Trailing attachment metadata");
            return List.copyOf(items);
        } finally { Arrays.fill(bytes, (byte) 0); }
    }
}
