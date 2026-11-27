package org.signalarchiver.viewer.store;

import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteStatement;
import com.example.signalarchivereader.backup.LegacyLayoutReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;

/** Source-local legacy records. Only opaque keys, counts and ordinal positions are indexed. */
final class LegacyArchivePages {
    private static final String SOURCES = "legacy_page_sources";
    private static final String CHATS = "legacy_page_chats";
    private static final String MESSAGES = "legacy_page_messages";
    private static final String NAMES = "legacy_page_names";
    private static final String ORDER_INDEX = "legacy_page_order";
    private static final String KEY_LIST = "('" + SOURCES + "','" + CHATS + "','"
            + MESSAGES + "','" + NAMES + "','" + ORDER_INDEX + "')";
    private static final Map<String,String> SCHEMA = Map.of(
        SOURCES, "CREATE TABLE " + SOURCES + " (token TEXT PRIMARY KEY NOT NULL REFERENCES "
                + "source_evidence_v4(source_token) ON DELETE CASCADE, message_count INTEGER NOT NULL, "
                + "sealed BLOB NOT NULL)",
        CHATS, "CREATE TABLE " + CHATS + " (token TEXT PRIMARY KEY NOT NULL, source TEXT NOT NULL REFERENCES "
                + SOURCES + "(token) ON DELETE CASCADE, sealed BLOB NOT NULL)",
        MESSAGES, "CREATE TABLE " + MESSAGES + " (token TEXT NOT NULL UNIQUE, "
                + "chat TEXT NOT NULL REFERENCES " + CHATS + "(token) ON DELETE CASCADE, "
                + "position INTEGER NOT NULL, sealed BLOB NOT NULL)",
        NAMES, "CREATE TABLE " + NAMES + " (source TEXT NOT NULL REFERENCES " + SOURCES
                + "(token) ON DELETE CASCADE, token TEXT NOT NULL, sealed BLOB NOT NULL, "
                + "PRIMARY KEY(source,token)) WITHOUT ROWID",
        ORDER_INDEX, "CREATE INDEX " + ORDER_INDEX + " ON " + MESSAGES + "(chat,position)");
    private static final String PREFIX = "legacy-page:";
    private static final int VERSION = 1;
    private static final int SOURCE_VERSION = 2;
    private static final int MAX_FIELD = 512 * 1024;
    private static final long MAX_BODY_STORAGE = 512L << 20;
    private static final long MAX_ARCHIVE_MESSAGES = 2_000_000;

    private final SQLiteDatabase db;
    private final VaultCrypto crypto;
    private final VaultStreamMedia media;
    private boolean present;

    LegacyArchivePages(SQLiteDatabase db, VaultCrypto crypto, VaultStreamMedia media) throws IOException {
        this.db = db;
        this.crypto = crypto;
        this.media = media;
        present = verify();
    }

    private boolean verify() throws IOException {
        int count = 0;
        try (Cursor c = db.rawQuery("SELECT name,sql FROM sqlite_master WHERE name IN " + KEY_LIST, null)) {
            while (c.moveToNext()) {
                count++;
                if (!SCHEMA.get(c.getString(0)).equals(c.getString(1))) {
                    throw new IOException("Legacy paging schema does not match");
                }
            }
        }
        if (count == 0) return false;
        if (count != SCHEMA.size()) throw new IOException("Legacy paging schema is incomplete");
        try (Cursor c = db.rawQuery("SELECT 1 FROM sqlite_master WHERE type='trigger' AND tbl_name IN "
                + KEY_LIST + " LIMIT 1", null)) {
            if (c.moveToFirst()) throw new IOException("Unexpected legacy paging trigger");
        }
        return true;
    }

    private void createIfMissing() throws IOException {
        if (!db.inTransaction()) throw new IOException("Legacy page publication needs a transaction");
        if (present) return;
        for (String object : List.of(SOURCES, CHATS, MESSAGES, NAMES, ORDER_INDEX)) {
            db.execSQL(SCHEMA.get(object));
        }
        // The caller changes the cached presence state only after the transaction commits.
        if (!verify()) throw new IOException("Legacy paging schema was not installed");
    }

    void committed() {
        present = true;
    }

    static boolean handles(String chatId) {
        return chatId != null && chatId.startsWith(PREFIX);
    }

    boolean hasImport() {
        if (!present) return false;
        try (Cursor c = db.rawQuery("SELECT 1 FROM " + SOURCES + " LIMIT 1", null)) {
            return c.moveToFirst();
        }
    }

    boolean verifiesSource(String source, long messageCount) throws IOException, GeneralSecurityException {
        if (!present) return false;
        try (Cursor c = db.rawQuery("SELECT message_count,sealed FROM " + SOURCES + " WHERE token=?",
                new String[]{source})) {
            if (!c.moveToFirst() || c.getLong(0) != messageCount) return false;
            sourceInfo(source, messageCount, c.getBlob(1));
            return true;
        }
    }

    LegacyLayoutReader.ExportGap exportGap() throws IOException, GeneralSecurityException {
        if (!present) return LegacyLayoutReader.ExportGap.NONE;
        try (Cursor c = db.rawQuery("SELECT token,message_count,sealed FROM " + SOURCES, null)) {
            while (c.moveToNext()) {
                var info = sourceInfo(c.getString(0), c.getLong(1), c.getBlob(2));
                if (info.gap() != LegacyLayoutReader.ExportGap.NONE) return info.gap();
            }
        }
        return LegacyLayoutReader.ExportGap.NONE;
    }

    long omissions() throws GeneralSecurityException, IOException {
        if (!present) return 0;
        long total = 0;
        try (Cursor c = db.rawQuery("SELECT token,message_count,sealed FROM " + SOURCES, null)) {
            while (c.moveToNext()) {
                String token = c.getString(0);
                long messages = c.getLong(1);
                total = Math.addExact(total, sourceInfo(token, messages, c.getBlob(2)).missing());
            }
        }
        return total;
    }

    final class Writer implements LegacyLayoutReader.MessageSink, AutoCloseable {
        private final String source;
        private final BooleanSupplier cancelled;
        private final Map<Long,String> chats = new HashMap<>();
        private final List<Order> order = new ArrayList<>();
        private final SQLiteStatement insert;
        private long bytes;

        Writer(String source, BooleanSupplier cancelled) throws IOException, GeneralSecurityException {
            createIfMissing();
            this.source = source;
            this.cancelled = cancelled;
            db.execSQL("INSERT INTO " + SOURCES + "(token,message_count,sealed) VALUES(?,0,?)",
                    new Object[]{source, sourceMetadata(source, 0, 0, LegacyLayoutReader.ExportGap.NONE)});
            insert = db.compileStatement("INSERT INTO " + MESSAGES
                    + "(token,chat,position,sealed) VALUES(?,?,0,?)");
        }

        @Override public void accept(LegacyLayoutReader.Message message) throws IOException {
            check(cancelled);
            try {
                String chat = chats.get(message.thread());
                if (chat == null) {
                    chat = token("chat:" + source + ":" + message.thread());
                    db.execSQL("INSERT INTO " + CHATS + "(token,source,sealed) VALUES(?,?,?)",
                            new Object[]{chat, source, title(chat, source, fallback(message.thread()))});
                    chats.put(message.thread(), chat);
                }
                String id = messageToken(source, message.key());
                String role = Legacy298Display.evidence(message.type(), message.sender());
                String sender = message.sourceLocalSender();
                String evidence = sender == null ? role : role + "|" + sender;
                long time = message.received() > 0L ? message.received() : message.sent();
                byte[] plain = pack(out -> {
                    out.writeByte(VERSION);
                    field(out, message.key());
                    out.writeLong(time);
                    field(out, evidence);
                    field(out, message.body());
                });
                byte[] sealed;
                try {
                    bytes += plain.length;
                    if (bytes > MAX_BODY_STORAGE) throw new IOException("Legacy message text budget exceeded");
                    sealed = crypto.encrypt(domain("message:" + chat + ":" + id), plain);
                } finally { Arrays.fill(plain, (byte) 0); }
                insert.bindString(1, id);
                insert.bindString(2, chat);
                insert.bindBlob(3, sealed);
                long rowId = insert.executeInsert();
                if (rowId < 0) throw new IOException("Legacy message could not be stored");
                order.add(new Order(rowId, time));
            } catch (android.database.sqlite.SQLiteConstraintException duplicate) {
                throw new IOException("Duplicate legacy message identity", duplicate);
            } catch (GeneralSecurityException e) {
                throw new IOException("Legacy record encryption failed", e);
            } finally { insert.clearBindings(); }
        }

        @Override public boolean contains(String rawId) throws IOException {
            try (Cursor c = db.rawQuery("SELECT 1 FROM " + MESSAGES + " WHERE token=?",
                    new String[]{messageToken(source, rawId)})) {
                return c.moveToFirst();
            } catch (GeneralSecurityException e) {
                throw new IOException("Legacy identity verification failed", e);
            }
        }

        void finish(LegacyLayoutReader.Source decoded) throws IOException, GeneralSecurityException {
            if (order.size() != decoded.messageCount()) throw new IOException("Legacy message count mismatch");
            try (Cursor c = db.rawQuery("SELECT count(*), coalesce(sum(message_count),0) FROM "
                    + SOURCES, null)) {
                if (!c.moveToFirst() || c.getLong(0) > 32 || c.getLong(1) > MAX_ARCHIVE_MESSAGES - order.size()) {
                    throw new IOException("Paged legacy archive limit exceeded");
                }
            }
            order.sort(Comparator.comparingLong(Order::time).thenComparingLong(Order::row));
            try (SQLiteStatement write = db.compileStatement(
                    "UPDATE " + MESSAGES + " SET position=? WHERE rowid=?")) {
                for (int i = 0; i < order.size(); i++) {
                    check(cancelled);
                    write.bindLong(1, i + 1L);
                    write.bindLong(2, order.get(i).row);
                    if (write.executeUpdateDelete() != 1) throw new IOException("Legacy page row absent");
                }
            }
            for (var chat : chats.entrySet()) {
                check(cancelled);
                String title = decoded.threadNames().getOrDefault(chat.getKey(), fallback(chat.getKey()));
                db.execSQL("UPDATE " + CHATS + " SET sealed=? WHERE token=? AND source=?",
                        new Object[]{title(chat.getValue(), source, title), chat.getValue(), source});
            }
            try (SQLiteStatement write = db.compileStatement(
                    "INSERT INTO " + NAMES + "(source,token,sealed) VALUES(?,?,?)")) {
                write.bindString(1, source);
                for (var name : decoded.recipientNames().entrySet()) {
                    check(cancelled);
                    String token = actor(source, name.getKey().toString());
                    write.bindString(2, token);
                    write.bindBlob(3, seal("name:" + source + ":" + token, out -> field(out, name.getValue())));
                    write.executeInsert();
                }
            }
            db.execSQL("UPDATE " + SOURCES + " SET message_count=?, sealed=? WHERE token=?",
                    new Object[]{order.size(), sourceMetadata(source, order.size(),
                            decoded.missingMedia(), decoded.exportGap()), source});
        }

        void discard() {
            db.execSQL("DELETE FROM " + SOURCES + " WHERE token=?", new Object[]{source});
        }

        @Override public void close() { insert.close(); }
    }

    private record Order(long row, long time) {}
    private record Row(String key, long time, String evidence, String body) {}

    private String fallback(long thread) { return "Conversation " + thread; }

    void summaries(List<Vault.Chat> result) throws GeneralSecurityException, IOException {
        if (!present) return;
        try (Cursor c = db.rawQuery("SELECT c.token,c.source,c.sealed,m.token,m.sealed FROM "
                + CHATS + " c JOIN " + MESSAGES + " m ON m.rowid=("
                + "SELECT m2.rowid FROM " + MESSAGES + " m2 WHERE m2.chat=c.token "
                + "ORDER BY m2.position DESC LIMIT 1)", null)) {
            while (c.moveToNext()) {
                String chat = c.getString(0), source = c.getString(1);
                String title = read("chat:" + source + ":" + chat, c.getBlob(2), LegacyArchivePages::field);
                Row last = readMessage(chat, c.getString(3), c.getBlob(4));
                String summary = last.body;
                if (summary != null && summary.length() > 240) summary = summary.substring(0, 240);
                result.add(new Vault.Chat(PREFIX + chat, title, summary, last.time));
            }
        }
    }

    List<Vault.Message> messages(String id, int offset, int limit, boolean newest)
            throws IOException, GeneralSecurityException {
        List<Vault.Message> result = new ArrayList<>(limit);
        String chat = chatKey(id);
        if (!present || chat == null) return result;
        String source = chatSource(chat);
        if (source == null) return result;
        Map<String,String> names = new HashMap<>();
        try (Cursor c = db.rawQuery("SELECT token,sealed FROM " + MESSAGES
                + " WHERE chat=? ORDER BY position " + (newest ? "DESC" : "ASC") + " LIMIT ? OFFSET ?",
                new String[]{chat, Integer.toString(limit), Integer.toString(offset)})) {
            while (c.moveToNext()) {
                String token = c.getString(0);
                Row row = readMessage(chat, token, c.getBlob(1));
                int displayStart = row.evidence.indexOf('|');
                String evidence = displayStart < 0 ? row.evidence : row.evidence.substring(0, displayStart);
                Boolean outgoing = Legacy298Display.direction(evidence);
                String sender = displayStart < 0 ? lookupSender(source, evidence, names)
                        : row.evidence.substring(displayStart + 1);
                String label = Boolean.FALSE.equals(outgoing) ? (sender == null ? "Incoming" : sender) : null;
                List<Vault.AttachmentInfo> info = new ArrayList<>();
                for (var attachment : media.findBySource(source, row.key).items()) {
                    info.add(new Vault.AttachmentInfo(attachment.mime(), attachment.name(), attachment.size()));
                }
                result.add(new Vault.Message(token, row.time, outgoing, row.body,
                        sender, 1, 0, label, List.copyOf(info)));
            }
        }
        return result;
    }

    Vault.Attachment openAttachment(String id, String message, int index)
            throws IOException, GeneralSecurityException {
        String chat = chatKey(id);
        if (!present || chat == null || message == null || index < 0) return null;
        String source = chatSource(chat);
        if (source == null) return null;
        Row row;
        try (Cursor c = db.rawQuery("SELECT sealed FROM " + MESSAGES + " WHERE chat=? AND token=?",
                new String[]{chat, message})) {
            if (!c.moveToFirst()) return null;
            row = readMessage(chat, message, c.getBlob(0));
        }
        var record = media.findBySource(source, row.key);
        if (index >= record.items().size()) return null;
        var item = record.items().get(index);
        return new Vault.Attachment(item.mime(), null, media.open(record, item), item.size());
    }

    List<Vault.MediaRow> mediaRows(String id, int offset, int limit) throws IOException, GeneralSecurityException {
        String chat = chatKey(id);
        if (!present || chat == null) return List.of();
        String source = chatSource(chat);
        if (source == null) return List.of();
        List<Vault.MediaRow> result = new ArrayList<>(limit);
        try (Cursor rows = db.rawQuery("SELECT token,sealed FROM " + MESSAGES
                + " WHERE chat=? ORDER BY position DESC LIMIT ? OFFSET ?",
                new String[]{chat, Integer.toString(limit), Integer.toString(offset)})) {
            while (rows.moveToNext()) {
                String message = rows.getString(0);
                String record = readMediaRecordId(chat, message, rows.getBlob(1));
                List<Vault.AttachmentInfo> attachments = new ArrayList<>();
                for (var part : media.findBySource(source, record).items()) {
                    attachments.add(new Vault.AttachmentInfo(part.mime(), part.name(), part.size()));
                }
                result.add(new Vault.MediaRow(message, List.copyOf(attachments)));
            }
        }
        return result;
    }

    private static String chatKey(String id) {
        if (!handles(id)) return null;
        String key = id.substring(PREFIX.length());
        return key.matches("[0-9a-f]{64}") ? key : null;
    }

    private String chatSource(String chat) throws IOException, GeneralSecurityException {
        try (Cursor c = db.rawQuery("SELECT source,sealed FROM " + CHATS + " WHERE token=?", new String[]{chat})) {
            if (!c.moveToFirst()) return null;
            String source = c.getString(0);
            read("chat:" + source + ":" + chat, c.getBlob(1), LegacyArchivePages::field);
            return source;
        }
    }

    private String lookupSender(String source, String evidence, Map<String,String> cache)
            throws IOException, GeneralSecurityException {
        String id = evidence.substring(evidence.lastIndexOf(':') + 1);
        if (id.equals("0")) return null;
        if (cache.containsKey(id)) return cache.get(id);
        String actor = actor(source, id);
        String name = null;
        try (Cursor c = db.rawQuery("SELECT sealed FROM " + NAMES + " WHERE source=? AND token=?",
                new String[]{source, actor})) {
            if (c.moveToFirst()) name = read("name:" + source + ":" + actor, c.getBlob(0), LegacyArchivePages::field);
        }
        cache.put(id, name);
        return name;
    }

    private Row readMessage(String chat, String token, byte[] payload)
            throws GeneralSecurityException, IOException {
        return read("message:" + chat + ":" + token, payload, in -> {
            if (in.readUnsignedByte() != VERSION) throw new IOException("Unknown legacy message encoding");
            return new Row(field(in), in.readLong(), field(in), field(in));
        });
    }

    private String readMediaRecordId(String chat, String token, byte[] payload)
            throws GeneralSecurityException, IOException {
        return read("message:" + chat + ":" + token, payload, in -> {
            if (in.readUnsignedByte() != VERSION) throw new IOException("Unknown legacy message encoding");
            String id = field(in);
            in.readLong();
            skipField(in);
            skipField(in);
            if (id == null) throw new IOException("Missing legacy record identity");
            return id;
        });
    }

    private static void skipField(DataInputStream in) throws IOException {
        int length = in.readInt();
        if (length == -1) return;
        if (length < 0 || length > MAX_FIELD || in.skipBytes(length) != length) {
            throw new IOException("Invalid legacy archive field");
        }
    }

    private record SourceInfo(int missing, LegacyLayoutReader.ExportGap gap) {}

    private SourceInfo sourceInfo(String source, long messages, byte[] payload)
            throws GeneralSecurityException, IOException {
        return read("source:" + source, payload, in -> {
            int version = in.readUnsignedByte();
            if ((version != VERSION && version != SOURCE_VERSION) || in.readLong() != messages) {
                throw new IOException("Invalid legacy source metadata");
            }
            int missing = in.readInt();
            if (missing < 0) throw new IOException("Invalid legacy omission count");
            try {
                var gap = version == VERSION ? LegacyLayoutReader.ExportGap.NONE
                        : LegacyLayoutReader.ExportGap.valueOf(in.readUTF());
                return new SourceInfo(missing, gap);
            } catch (IllegalArgumentException failure) {
                throw new IOException("Invalid saved export reason", failure);
            }
        });
    }

    private byte[] sourceMetadata(String source, long messages, int missing, LegacyLayoutReader.ExportGap gap)
            throws GeneralSecurityException, IOException {
        return seal("source:" + source, out -> {
            out.writeByte(SOURCE_VERSION);
            out.writeLong(messages);
            out.writeInt(missing);
            out.writeUTF(gap.name());
        });
    }

    private byte[] title(String chat, String source, String title) throws GeneralSecurityException, IOException {
        return seal("chat:" + source + ":" + chat, out -> field(out, title));
    }

    private String messageToken(String source, String rawId) throws GeneralSecurityException {
        return token("msg:" + source + ":" + rawId);
    }
    private String actor(String source, String id) throws GeneralSecurityException {
        return token("actor:" + source + ":" + id);
    }
    private String token(String label) throws GeneralSecurityException {
        return crypto.token(domain(label).getBytes(StandardCharsets.US_ASCII));
    }
    private static String domain(String label) { return "legacy-paging:v1:" + label; }

    private interface Encode { void call(DataOutputStream out) throws IOException; }
    private interface Decode<T> { T call(DataInputStream in) throws IOException; }

    private static final class Buffer extends ByteArrayOutputStream {
        void wipe() { Arrays.fill(buf, (byte) 0); }
    }

    private static byte[] pack(Encode write) throws IOException {
        Buffer bytes = new Buffer();
        try (var out = new DataOutputStream(bytes)) {
            write.call(out);
            return bytes.toByteArray();
        } finally { bytes.wipe(); }
    }

    private byte[] seal(String label, Encode write) throws GeneralSecurityException, IOException {
        byte[] plain = pack(write);
        try { return crypto.encrypt(domain(label), plain); }
        finally { Arrays.fill(plain, (byte) 0); }
    }

    private <T> T read(String label, byte[] sealed, Decode<T> decode)
            throws GeneralSecurityException, IOException {
        if (sealed == null || sealed.length > MAX_FIELD + 1024) throw new IOException("Invalid legacy page payload");
        byte[] plain = crypto.decrypt(domain(label), sealed);
        try (var in = new DataInputStream(new ByteArrayInputStream(plain))) {
            T result = decode.call(in);
            if (in.read() != -1) throw new IOException("Trailing legacy page payload");
            return result;
        } finally { Arrays.fill(plain, (byte) 0); }
    }

    private static void field(DataOutputStream out, String value) throws IOException {
        if (value == null) {
            out.writeInt(-1);
            return;
        }
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        try {
            if (bytes.length > MAX_FIELD) throw new IOException("Legacy archive field is too long");
            out.writeInt(bytes.length);
            out.write(bytes);
        } finally { Arrays.fill(bytes, (byte) 0); }
    }
    private static String field(DataInputStream in) throws IOException {
        int length = in.readInt();
        if (length == -1) return null;
        if (length < 0 || length > MAX_FIELD) throw new IOException("Invalid legacy archive field");
        byte[] bytes = new byte[length];
        try {
            in.readFully(bytes);
            return new String(bytes, StandardCharsets.UTF_8);
        } finally { Arrays.fill(bytes, (byte) 0); }
    }

    private static void check(BooleanSupplier cancelled) throws IOException {
        if (cancelled.getAsBoolean() || Thread.currentThread().isInterrupted()) throw new IOException("Import cancelled");
    }
}
