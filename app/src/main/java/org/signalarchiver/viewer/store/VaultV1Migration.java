package org.signalarchiver.viewer.store;

import android.content.*;
import android.database.*;
import android.database.sqlite.*;
import java.io.*;
import java.nio.*;
import java.nio.charset.*;
import java.security.*;
import java.util.*;
import org.signalarchiver.viewer.importer.ImportModel;

final class VaultV1Migration {
  private static final String SCHEME = "vault-v1-historical-content";
  private static final String LEGACY_SCHEME = "signal-legacy-ciphertext-sha256";
  private static final int SOURCE_FORMAT_HISTORICAL_VAULT_V1 = 2;
  private static final int CODEC_MAGIC = 0x53415631;
  private static final int CODEC_VERSION = 1;
  private static final int TYPE_SOURCE = 1, TYPE_CONVERSATION = 2, TYPE_MESSAGE = 3;
  private static final int MAX_FIELD = 512 * 1024;
  private static final int MAX_RECORD = 1_100_000;
  private static final int MAX_SEALED = MAX_RECORD + 28;
  private static final long MAX_ROWS = 1_100_000L;
  private static final long MAX_CHATS = 100_000L;
  private static final long MAX_CHAT_METADATA = 16L * 1024 * 1024;
  private interface Writer { void write(DataOutputStream out) throws IOException; }
  private VaultV1Migration() {}

  static void requireLegacyImportAllowed(SQLiteDatabase db) throws IOException {
    int version = db.getVersion();
    if ((version != 2 && version != 4) || !db.inTransaction())
        throw new IOException("Legacy import requires a supported write transaction");
    if (rowCount(db, "source_v2") != 0 || rowCount(db, "conversation_origin") != 0 ||
        rowCount(db, "message_origin") != 0)
      throw new IOException("Legacy import unavailable after source publication");
  }
  static void recordLegacyImport(SQLiteDatabase db, VaultCrypto crypto)
      throws IOException, GeneralSecurityException {
    requireLegacyImportAllowed(db);
    requireForeignKeys(db);
    verifyV2Columns(db);
    long chats = rowCount(db, "chats"), messages = rowCount(db, "messages");
    if (chats > MAX_CHATS) throw new IOException("Chat count limit exceeded");
    validateChatBudget(db, chats);
    Summary summary = readSummary(db, crypto);
    if (!summary.present) throw new IOException("Legacy import summary missing");
    Scan scan = scan(db, crypto, chats, messages, summary);
    String source = token(crypto, "source", SCHEME, scan.contentDigest);
    String identity = token(crypto, "identity", SCHEME, scan.contentDigest);
    insertSource(db, crypto, source, identity, messages, summary, scan.contentDigest,
        SOURCE_FORMAT_HISTORICAL_VAULT_V1, SCHEME);
    if (writeConversationOrigins(db, crypto, source, scan.chats) != chats ||
        writeMessageOrigins(db, crypto, source, scan.chats, null) != messages)
      throw new IOException("Archive changed during legacy publication");
    verifyForeignKeys(db);
  }

  static long sourceCount(SQLiteDatabase db) throws IOException {
    return rowCount(db, "source_v2");
  }

  static boolean hasAuthenticatedLegacyImport(SQLiteDatabase db, VaultCrypto crypto, String digest)
      throws IOException, GeneralSecurityException {
    String source = token(crypto, "source", LEGACY_SCHEME, digest);
    String identity = token(crypto, "identity", LEGACY_SCHEME, digest);
    try (Cursor existing = db.rawQuery("SELECT token FROM source_v2 WHERE identity_token=?",
        new String[] {identity})) {
      if (!existing.moveToFirst()) return false;
      if (!source.equals(existing.getString(0))) throw new IOException("Invalid source identity");
      return true;
    }
  }

  static boolean recordAuthenticatedLegacyImport(SQLiteDatabase db, VaultCrypto crypto,
      byte[] ciphertextDigest, long lastChatRow, long lastMessageRow, long messageCount,
      long skippedFrames, long skippedBinary) throws IOException, GeneralSecurityException {
    int version = db.getVersion();
    if ((version != 2 && version != 4) || !db.inTransaction())
        throw new IOException("Legacy import requires a supported write transaction");
    requireForeignKeys(db);
    verifyV2Columns(db);
    String digest = hex(ciphertextDigest);
    if (hasAuthenticatedLegacyImport(db, crypto, digest)) return false;
    String source = token(crypto, "source", LEGACY_SCHEME, digest);
    String identity = token(crypto, "identity", LEGACY_SCHEME, digest);
    long chats = rowCount(db, "chats");
    if (chats > MAX_CHATS) throw new IOException("Chat count limit exceeded");
    validateChatBudget(db, chats);
    rowCount(db, "messages");
    Map<String, ChatInfo> importedChats = new LinkedHashMap<>();
    try (Cursor rows = db.rawQuery(
        "SELECT rowid,token,length(payload),payload FROM chats WHERE rowid>? ORDER BY rowid",
        new String[] {Long.toString(lastChatRow)})) {
      while (rows.moveToNext()) {
        ChatInfo chat = readChat(rows, crypto);
        importedChats.put(chat.token, chat);
      }
    }
    if (importedChats.isEmpty()) throw new IOException("Missing imported conversations");
    Summary summary = new Summary(skippedFrames, skippedBinary, true);
    insertSource(db, crypto, source, identity, messageCount, summary, digest,
        ImportModel.Format.LEGACY_BACKUP.ordinal(), LEGACY_SCHEME);
    writeConversationOrigins(db, crypto, source, importedChats);
    if (writeMessageOrigins(db, crypto, source, importedChats, lastMessageRow)
        != messageCount) throw new IOException("Archive changed during legacy publication");
    verifyForeignKeys(db);
    return true;
  }

  static void migrate(SQLiteDatabase db, VaultCrypto crypto, Runnable hook)
      throws IOException, GeneralSecurityException {
    int version = db.getVersion();
    if (version == 2) return;
    if (version != 1) throw new IOException("Unsupported archive database");
    if (ImportModel.MessageKind.UNKNOWN.ordinal() != 5)
      throw new IOException("Unexpected UNKNOWN message kind ordinal");
    requireForeignKeys(db);
    db.beginTransaction();
    try {
      if (db.getVersion() != 1) throw new IOException("Unsupported migration source version");
      long chats = rowCount(db, "chats"), messages = rowCount(db, "messages");
      if (chats > MAX_CHATS) throw new IOException("Chat count limit exceeded");
      validateChatBudget(db, chats);
      Summary summary = readSummary(db, crypto);
      Scan scan = scan(db, crypto, chats, messages, summary);
      rejectPreexistingV2Objects(db);
      createV2Tables(db);
      verifyV2Columns(db);
      boolean historical = chats != 0 || messages != 0 || summary.present;
      if (historical) {
        String source = token(crypto, "source", SCHEME, scan.contentDigest);
        String identity = token(crypto, "identity", SCHEME, scan.contentDigest);
        insertSource(db, crypto, source, identity, messages, summary, scan.contentDigest,
            SOURCE_FORMAT_HISTORICAL_VAULT_V1, SCHEME);
        if (writeConversationOrigins(db, crypto, source, scan.chats) != chats ||
            writeMessageOrigins(db, crypto, source, scan.chats, null) != messages)
          throw new IOException("Archive changed during migration");
      }
      verifyForeignKeys(db);
      if (hook != null) hook.run();
      db.setVersion(2);
      db.setTransactionSuccessful();
    } finally { db.endTransaction(); }
  }
  private static void createV2Tables(SQLiteDatabase db) {
    db.execSQL("CREATE TABLE IF NOT EXISTS source_v2 (" +
        "token TEXT PRIMARY KEY NOT NULL, identity_token TEXT NOT NULL UNIQUE, " +
        "record_count INTEGER NOT NULL, payload BLOB NOT NULL)");
    db.execSQL("CREATE TABLE IF NOT EXISTS conversation_origin (" +
        "alias_token TEXT PRIMARY KEY NOT NULL, " +
        "source_token TEXT NOT NULL REFERENCES source_v2(token), " +
        "chat_token TEXT NOT NULL REFERENCES chats(token), payload BLOB NOT NULL)");
    db.execSQL("CREATE INDEX IF NOT EXISTS conversation_origin_chat ON conversation_origin(chat_token)");
    db.execSQL("CREATE TABLE IF NOT EXISTS message_origin (" +
        "source_token TEXT NOT NULL REFERENCES source_v2(token), local_key TEXT NOT NULL, " +
        "message_token TEXT NOT NULL REFERENCES messages(token), candidate_token TEXT, " +
        "payload BLOB NOT NULL, PRIMARY KEY(source_token,local_key))");
    db.execSQL("CREATE INDEX IF NOT EXISTS message_origin_message ON message_origin(message_token)");
    db.execSQL("CREATE INDEX IF NOT EXISTS message_origin_candidate ON message_origin(candidate_token)");
  }
  private static void rejectPreexistingV2Objects(SQLiteDatabase db) throws IOException {
    String[] names = {"source_v2", "conversation_origin", "message_origin",
        "conversation_origin_chat", "message_origin_message", "message_origin_candidate"};
    try (Cursor c = db.rawQuery("SELECT name FROM sqlite_master WHERE name IN (?,?,?,?,?,?)", names)) {
      if (c.moveToFirst()) throw new IOException("Unexpected partial v2 schema in v1 archive");
    }
  }
  private static void verifyV2Columns(SQLiteDatabase db) throws IOException {
    columns(db, "source_v2", new String[] {"token", "identity_token", "record_count", "payload"});
    columns(db, "conversation_origin", new String[] {"alias_token", "source_token", "chat_token", "payload"});
    columns(db, "message_origin", new String[] {"source_token", "local_key", "message_token", "candidate_token", "payload"});
  }
  private static void columns(SQLiteDatabase db, String table, String[] expected) throws IOException {
    try (Cursor c = db.rawQuery("PRAGMA table_info(" + table + ")", null)) {
      int i = 0;
      while (c.moveToNext()) {
        if (i >= expected.length || !expected[i].equals(c.getString(1)))
          throw new IOException("Unexpected migration table layout");
        i++;
      }
      if (i != expected.length) throw new IOException("Incomplete migration table layout");
    }
  }
  private static void requireForeignKeys(SQLiteDatabase db) throws IOException {
    try (Cursor c = db.rawQuery("PRAGMA foreign_keys", null)) {
      if (!c.moveToFirst() || c.getInt(0) != 1) throw new IOException("Archive foreign keys are not enabled");
    }
  }
  private static void verifyForeignKeys(SQLiteDatabase db) throws IOException {
    try (Cursor c = db.rawQuery("PRAGMA foreign_key_check", null)) {
      if (c.moveToFirst()) throw new IOException("Archive foreign-key validation failed");
    }
  }
  private static long rowCount(SQLiteDatabase db, String table) throws IOException {
    try (Cursor c = db.rawQuery("SELECT COUNT(*) FROM " + table, null)) {
      if (!c.moveToFirst()) throw new IOException("Cannot count archive rows");
      long n = c.getLong(0);
      if (n < 0 || n > MAX_ROWS) throw new IOException("Archive row limit exceeded");
      return n;
    }
  }
  private static void validateChatBudget(SQLiteDatabase db, long expected) throws IOException {
    long count = 0, bytes = 0;
    try (Cursor c = db.rawQuery("SELECT length(payload) FROM chats", null)) {
      while (c.moveToNext()) {
        if (c.isNull(0)) throw new IOException("Missing chat payload");
        long n = c.getLong(0);
        if (n < 1 || n > MAX_SEALED || n > MAX_CHAT_METADATA - bytes)
          throw new IOException("Chat metadata limit exceeded");
        bytes += n;
        if (++count > MAX_CHATS) throw new IOException("Chat count limit exceeded");
      }
    }
    if (count != expected) throw new IOException("Archive changed during migration");
  }
  private static Summary readSummary(SQLiteDatabase db, VaultCrypto crypto)
      throws IOException, GeneralSecurityException {
    try (Cursor c = db.rawQuery("SELECT id,length(payload),payload FROM summary", null)) {
      if (!c.moveToFirst()) return new Summary(0, 0, false);
      if (c.getLong(0) != 1) throw new IOException("Invalid archive summary row");
      byte[] plain = decryptBlob(c, 1, 2, crypto, "summary");
      try (DataInputStream in = reader(plain)) {
        long frames = in.readLong(), binary = in.readLong();
        if (frames < 0 || binary < 0 || in.read() != -1 || c.moveToNext())
          throw new IOException("Invalid archive summary");
        return new Summary(frames, binary, true);
      } finally { Arrays.fill(plain, (byte) 0); }
    }
  }
  private static Scan scan(SQLiteDatabase db, VaultCrypto crypto, long chatCount,
      long messageCount, Summary summary) throws IOException, GeneralSecurityException {
    MessageDigest digest = sha256();
    LinkedHashMap<String, ChatInfo> chats = new LinkedHashMap<>();
    updateDigest(digest, out -> {
      field(out, SCHEME); out.writeInt(1); out.writeLong(chatCount);
      out.writeBoolean(summary.present); out.writeLong(messageCount); out.writeLong(summary.skippedFrames);
      out.writeLong(summary.skippedBinary);
    });
    try (Cursor c = db.rawQuery("SELECT rowid,token,length(payload),payload FROM chats ORDER BY rowid", null)) {
      long seen = 0;
      while (c.moveToNext()) {
        ChatInfo chat = readChat(c, crypto);
        if (chats.put(chat.token, chat) != null) throw new IOException("Duplicate chat token");
        updateDigest(digest, out -> {
          out.writeByte(1); out.writeLong(chat.rowid); field(out, chat.token);
          field(out, chat.id); field(out, chat.title);
        });
        seen++;
      }
      if (seen != chatCount) throw new IOException("Archive changed during migration");
    }
    try (Cursor c = db.rawQuery("SELECT seq,token,chat,length(payload),payload FROM messages ORDER BY seq", null)) {
      long seen = 0, previous = 0; boolean havePrevious = false;
      while (c.moveToNext()) {
        long seq = c.getLong(0);
        if (havePrevious && seq <= previous) throw new IOException("Invalid message sequence");
        previous = seq; havePrevious = true;
        String messageToken = c.getString(1), chatToken = c.getString(2);
        ChatInfo chat = chats.get(chatToken);
        if (chat == null) throw new IOException("Message references unknown chat");
        MessageInfo msg = readMessage(c, crypto, chat);
        if (!messageToken.equals(token(crypto, "message", chat.id, msg.id)))
          throw new IOException("Invalid historical message token");
        updateDigest(digest, out -> {
          out.writeByte(2); out.writeLong(seq); field(out, messageToken);
          field(out, chatToken); field(out, msg.id); out.writeLong(msg.time);
          out.writeByte(msg.direction); field(out, msg.body);
        });
        seen++;
      }
      if (seen != messageCount) throw new IOException("Archive changed during migration");
    }
    return new Scan(chats, hex(digest.digest()));
  }
  private static void insertSource(SQLiteDatabase db, VaultCrypto crypto, String source,
      String identity, long count, Summary s, String digest, int format, String scheme)
      throws IOException, GeneralSecurityException {
    byte[] sealed = seal(crypto, "vault:v2:migration:source:" + source, out -> {
      header(out, TYPE_SOURCE); writeIntField(out, 1, format);
      writeStringField(out, 2, scheme); writeStringField(out, 3, digest);
      writeLongField(out, 4, count); writeLongField(out, 5, s.skippedFrames);
      writeLongField(out, 6, s.skippedBinary); writeNullField(out, 7); writeNullField(out, 8);
      writeBooleanField(out, 9, s.present);
    });
    try {
      ContentValues v = new ContentValues(); v.put("token", source); v.put("identity_token", identity);
      v.put("record_count", Long.valueOf(count)); v.put("payload", sealed);
      db.insertOrThrow("source_v2", null, v);
    } finally { Arrays.fill(sealed, (byte) 0); }
  }
  private static long writeConversationOrigins(SQLiteDatabase db, VaultCrypto crypto,
      String source, Map<String, ChatInfo> chats) throws IOException, GeneralSecurityException {
    long written = 0;
    for (ChatInfo chat : chats.values()) {
      String alias = token(crypto, "alias", source, chat.token);
      byte[] sealed = seal(crypto, "vault:v2:migration:conversation:" + source + ":" + alias, out -> {
        header(out, TYPE_CONVERSATION); writeStringField(out, 1, chat.id);
        writeStringField(out, 2, chat.title); writeNullField(out, 3);
      });
      try {
        ContentValues v = new ContentValues(); v.put("alias_token", alias); v.put("source_token", source);
        v.put("chat_token", chat.token); v.put("payload", sealed);
        db.insertOrThrow("conversation_origin", null, v);
      } finally { Arrays.fill(sealed, (byte) 0); }
      written++;
    }
    return written;
  }
  private static long writeMessageOrigins(SQLiteDatabase db, VaultCrypto crypto,
      String source, Map<String, ChatInfo> chats, Long afterSeq)
      throws IOException, GeneralSecurityException {
    long written = 0;
    String selection = afterSeq == null ? "" : " WHERE seq>?";
    String[] arguments = afterSeq == null ? null : new String[] {afterSeq.toString()};
    try (Cursor c = db.rawQuery("SELECT seq,token,chat,length(payload),payload FROM messages"
        + selection + " ORDER BY seq", arguments)) {
      while (c.moveToNext()) {
        long seq = c.getLong(0); String messageToken = c.getString(1), chatToken = c.getString(2);
        ChatInfo chat = chats.get(chatToken);
        if (chat == null) throw new IOException("Message references unknown chat");
        MessageInfo msg = readMessage(c, crypto, chat);
        String localKey = token(crypto, "local", source, chatToken, msg.id);
        byte[] sealed = seal(crypto, "vault:v2:migration:message:" + source + ":" + localKey, out -> {
          header(out, TYPE_MESSAGE); writeStringField(out, 1, chat.token);
          writeStringField(out, 2, msg.id); writeLongField(out, 3, seq); writeLongField(out, 4, msg.time);
          writeIntField(out, 5, msg.direction); writeIntField(out, 6, ImportModel.MessageKind.UNKNOWN.ordinal());
          writeStringField(out, 7, msg.body); writeNullField(out, 8); writeNullField(out, 9);
          writeNullField(out, 10); writeStringField(out, 11, msg.rawDigest); writeStringField(out, 12, messageToken);
        });
        try {
          ContentValues v = new ContentValues(); v.put("source_token", source); v.put("local_key", localKey);
          v.put("message_token", messageToken); v.putNull("candidate_token"); v.put("payload", sealed);
          db.insertOrThrow("message_origin", null, v);
        } finally { Arrays.fill(sealed, (byte) 0); }
        written++;
      }
    }
    return written;
  }
  private static ChatInfo readChat(Cursor c, VaultCrypto crypto) throws IOException, GeneralSecurityException {
    String storedToken = c.getString(1);
    byte[] plain = decryptBlob(c, 2, 3, crypto, "chat:" + storedToken);
    try (DataInputStream in = reader(plain)) {
      String id = field(in), title = field(in);
      if (in.read() != -1 || !storedToken.equals(token(crypto, "chat", id)))
        throw new IOException("Invalid historical chat record");
      return new ChatInfo(c.getLong(0), storedToken, id, title);
    } finally { Arrays.fill(plain, (byte) 0); }
  }
  private static MessageInfo readMessage(Cursor c, VaultCrypto crypto, ChatInfo chat)
      throws IOException, GeneralSecurityException {
    String storedToken = c.getString(1), storedChat = c.getString(2);
    if (!chat.token.equals(storedChat)) throw new IOException("Invalid historical chat reference");
    byte[] plain = decryptBlob(c, 3, 4, crypto, "msg:" + storedChat + ":" + storedToken);
    try (DataInputStream in = reader(plain)) {
      String id = field(in); long time = in.readLong(); int direction = in.readUnsignedByte(); String body = field(in);
      if (in.read() != -1 || direction > 2) throw new IOException("Invalid historical message record");
      return new MessageInfo(id, time, direction, body, hex(sha256().digest(plain)));
    } finally { Arrays.fill(plain, (byte) 0); }
  }
  private static byte[] decryptBlob(Cursor c, int lengthColumn, int blobColumn,
      VaultCrypto crypto, String domain) throws IOException, GeneralSecurityException {
    if (c.isNull(lengthColumn)) throw new IOException("Missing archive payload");
    long size = c.getLong(lengthColumn);
    if (size < 1 || size > MAX_SEALED) throw new IOException("Archive payload limit exceeded");
    byte[] sealed = c.getBlob(blobColumn);
    if (sealed == null || sealed.length != size) throw new IOException("Invalid archive payload");
    try {
      byte[] plain = crypto.decrypt(domain, sealed);
      if (plain.length > MAX_RECORD) { Arrays.fill(plain, (byte) 0); throw new IOException("Decrypted record limit exceeded"); }
      return plain;
    } finally { Arrays.fill(sealed, (byte) 0); }
  }
  private static byte[] seal(VaultCrypto crypto, String domain, Writer writer) throws IOException, GeneralSecurityException {
    byte[] plain = pack(writer);
    try { return crypto.encrypt(domain, plain); } finally { Arrays.fill(plain, (byte) 0); }
  }
  private static String token(VaultCrypto crypto, String... parts) throws IOException, GeneralSecurityException {
    byte[] input = pack(out -> { for (String part : parts) field(out, part); });
    try { return crypto.token(input); } finally { Arrays.fill(input, (byte) 0); }
  }
  private static void updateDigest(MessageDigest digest, Writer writer) throws IOException {
    byte[] bytes = pack(writer); try { digest.update(bytes); } finally { Arrays.fill(bytes, (byte) 0); }
  }
  private static byte[] pack(Writer writer) throws IOException {
    BoundedBuffer b = new BoundedBuffer(MAX_RECORD); DataOutputStream out = new DataOutputStream(b);
    try { writer.write(out); out.flush(); return b.takeAndWipe(); }
    finally { try { out.close(); } finally { b.close(); } }
  }
  private static void header(DataOutputStream out, int type) throws IOException {
    out.writeInt(CODEC_MAGIC); out.writeShort(CODEC_VERSION); out.writeByte(type);
  }
  private static void writeNullField(DataOutputStream out, int tag) throws IOException {
    out.writeByte(tag); out.writeByte(0); out.writeInt(-1);
  }
  private static void writeStringField(DataOutputStream out, int tag, String value) throws IOException {
    if (value == null) { writeNullField(out, tag); return; }
    byte[] b = utf8(value);
    try { out.writeByte(tag); out.writeByte(1); out.writeInt(b.length); out.write(b); }
    finally { Arrays.fill(b, (byte) 0); }
  }
  private static void writeLongField(DataOutputStream out, int tag, long value) throws IOException {
    out.writeByte(tag); out.writeByte(2); out.writeInt(8); out.writeLong(value);
  }
  private static void writeIntField(DataOutputStream out, int tag, int value) throws IOException {
    out.writeByte(tag); out.writeByte(3); out.writeInt(4); out.writeInt(value);
  }
  private static void writeBooleanField(DataOutputStream out, int tag, boolean value) throws IOException {
    out.writeByte(tag); out.writeByte(4); out.writeInt(1); out.writeBoolean(value);
  }
  private static void field(DataOutputStream out, String value) throws IOException {
    if (value == null) throw new IOException("Invalid archive field"); byte[] b = utf8(value);
    try { out.writeInt(b.length); out.write(b); } finally { Arrays.fill(b, (byte) 0); }
  }
  private static String field(DataInputStream in) throws IOException {
    int size = in.readInt(); if (size < 0 || size > MAX_FIELD) throw new IOException("Invalid encrypted record");
    byte[] b = new byte[size];
    try {
      in.readFully(b);
      return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
          .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(b)).toString();
    } catch (java.nio.charset.CharacterCodingException e) { throw new IOException("Invalid UTF-8 archive field", e); }
    finally { Arrays.fill(b, (byte) 0); }
  }
  private static byte[] utf8(String value) throws IOException {
    if (value.length() > MAX_FIELD) throw new IOException("Archive field too long");
    ByteBuffer b = ByteBuffer.allocate(Math.max(8, Math.min(MAX_FIELD, value.length() * 3)));
    java.nio.charset.CharsetEncoder e = StandardCharsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT);
    try {
      java.nio.charset.CoderResult r = e.encode(CharBuffer.wrap(value), b, true);
      if (r.isError()) r.throwException(); if (r.isOverflow()) throw new IOException("Archive field too long");
      r = e.flush(b); if (r.isError()) r.throwException(); if (r.isOverflow()) throw new IOException("Archive field too long");
    } catch (java.nio.charset.CharacterCodingException e2) { throw new IOException("Invalid UTF-16 archive field", e2); }
    return Arrays.copyOf(b.array(), b.position());
  }
  private static DataInputStream reader(byte[] bytes) { return new DataInputStream(new ByteArrayInputStream(bytes)); }
  private static MessageDigest sha256() throws GeneralSecurityException {
    try { return MessageDigest.getInstance("SHA-256"); }
    catch (java.security.NoSuchAlgorithmException e) { throw new GeneralSecurityException(e); }
  }
  private static String hex(byte[] bytes) {
    StringBuilder s = new StringBuilder(bytes.length * 2);
    for (byte b : bytes) s.append(String.format(java.util.Locale.ROOT, "%02x", b & 255)); return s.toString();
  }
  private static final class BoundedBuffer extends OutputStream {
    private final int limit; private byte[] bytes; private int size; private boolean closed;
    BoundedBuffer(int limit) {
      if (limit < 1) throw new IllegalArgumentException("Invalid buffer limit");
      this.limit = limit; this.bytes = new byte[Math.min(1024, limit)];
    }
    @Override public synchronized void write(int value) throws IOException { ensureWritable(1); bytes[size++] = (byte) value; }
    @Override public synchronized void write(byte[] src, int off, int len) throws IOException {
      if (src == null) throw new NullPointerException("src");
      if (off < 0 || len < 0 || off > src.length - len) throw new IndexOutOfBoundsException();
      ensureWritable(len); System.arraycopy(src, off, bytes, size, len); size += len;
    }
    private void ensureWritable(int len) throws IOException {
      if (closed) throw new IOException("Buffer closed");
      if (len > limit - size) throw new IOException("Archive record limit exceeded");
      int needed = size + len;
      if (needed > bytes.length) {
        int doubled = bytes.length > limit / 2 ? limit : bytes.length * 2;
        int capacity = Math.max(needed, doubled); bytes = Arrays.copyOf(bytes, Math.min(limit, capacity));
      }
    }
    synchronized byte[] takeAndWipe() throws IOException {
      if (closed) throw new IOException("Buffer closed");
      byte[] result = Arrays.copyOf(bytes, size); Arrays.fill(bytes, (byte) 0); size = 0; return result;
    }
    @Override public synchronized void close() {
      if (bytes != null) Arrays.fill(bytes, (byte) 0); bytes = null; size = 0; closed = true;
    }
  }
  private static final class Summary {
    final long skippedFrames, skippedBinary;
    final boolean present;
    Summary(long frames, long binary, boolean present) {
      skippedFrames = frames; skippedBinary = binary; this.present = present;
    }
  }
  private static final class ChatInfo {
    final long rowid; final String token, id, title;
    ChatInfo(long rowid, String token, String id, String title) { this.rowid = rowid; this.token = token; this.id = id; this.title = title; }
  }
  private static final class MessageInfo {
    final String id, body, rawDigest; final long time; final int direction;
    MessageInfo(String id, long time, int direction, String body, String rawDigest) {
      this.id = id; this.time = time; this.direction = direction; this.body = body; this.rawDigest = rawDigest;
    }
  }
  private static final class Scan {
    final LinkedHashMap<String, ChatInfo> chats; final String contentDigest;
    Scan(LinkedHashMap<String, ChatInfo> chats, String digest) { this.chats = chats; contentDigest = digest; }
  }
}
