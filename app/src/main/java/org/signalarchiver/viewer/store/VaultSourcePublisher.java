package org.signalarchiver.viewer.store;

import android.content.ContentValues;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import org.signalarchiver.backup.ExportEvidence;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.TreeMap;
import java.util.SortedMap;
import java.util.Locale;
import java.util.LinkedHashMap;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.regex.Pattern;

/**
 * Atomic, encrypted, durable per-source staging for the retained v3 projection tables.
 *
 * <p>Staged interim retention only: no cross-source merge, no v4 rows, no export envelope,
 * no UI, no media stream. Identical content in two sources stays two distinct occurrences
 * until a verified account/merge phase exists.
 *
 * <p>No clear text, media bytes, SQL or digest appears outside AEAD-sealed payloads. Both
 * {@code local_key} columns hold keyed tokens, never source IDs. Every AEAD domain binds the
 * source token plus the chat/message token of the row it protects, so ciphertext cannot be
 * swapped between rows, chats or sources. Dedup commits to the full normalized content of the
 * batch, so equal IDs with different bodies never dedup.
 *
 * <p>Reported limits: text budgets are UTF-8 upper bounds (lone surrogates counted as 3, so a
 * batch may be rejected marginally early, never late); one row's plaintext may not exceed
 * {@link #MAX_ROW_PLAINTEXT}, which caps every sealed BLOB well inside a 2 MiB CursorWindow;
 * reading pre-checks {@code length(payload)} with a scalar query before {@code getBlob}, at
 * table granularity for chats and origins; token strings are assumed ASCII (a non-ASCII token
 * makes {@code VaultCrypto.ascii} fail loudly rather than produce ambiguous AAD).
 */
public final class VaultSourcePublisher {

    public static final String LEGACY_BACKUP = "LEGACY_BACKUP";
    public static final String MODERN_ONDEVICE_BACKUP = "MODERN_ONDEVICE_BACKUP";

    public static final int MAX_RECORDS = 10_000;
    public static final int MAX_TEXT_BYTES = 512 * 1024;
    public static final int MAX_MEDIA_BYTES = 1 << 20;
    public static final long MAX_TOTAL_MEDIA_BYTES = 8L << 20;
    public static final long MAX_TOTAL_TEXT_BYTES = 16L << 20;
    public static final int MAX_ROW_PLAINTEXT = 1_500_000;

    private static final int MAX_SEALED = MAX_ROW_PLAINTEXT + 32;
    private static final int MAGIC = 0x56535031;
    private static final int VERSION = 1;
    private static final int ORIGIN_VERSION_WITH_KNOWN_EMPTY_ATTACHMENTS = 2;
    private static final int SOURCE_VERSION_WITH_EVIDENCE = 2;

    private static final int SOURCE_VERSION_WITH_NAMES = 3;
    private static final int SOURCE_VERSION_WITH_LEGACY_PROFILE = 4;
    private static final int MAX_DISPLAY_NAME_ENTRIES = 1024;
    private static final int MAX_DISPLAY_NAME_BYTES = 256;
    private static final int MAX_DISPLAY_NAMES_AGGREGATE = 64 * 1024;
    private static final Pattern CANONICAL_ACI =
            Pattern.compile("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}");
    private static final Pattern SHA256 = Pattern.compile("^[0-9a-f]{64}$");

    private static final String T_SOURCE = "vsp:token:source:v1";
    private static final String T_IDENTITY = "vsp:token:identity:v1";
    private static final String T_CHAT = "vsp:token:chat:v1";
    private static final String T_MESSAGE = "vsp:token:message:v1";
    private static final String T_CKEY = "vsp:key:chat:v1";
    private static final String T_OKEY = "vsp:key:record:v1";
    private static final String S_SOURCE = "vsp:seal:source:v1";
    private static final String S_CHAT = "vsp:seal:chat:v1";
    private static final String S_CONV = "vsp:seal:conversation-origin:v1";
    private static final String S_MESSAGE = "vsp:seal:message:v1";
    private static final String S_ORIGIN = "vsp:seal:origin:v1";

    private VaultSourcePublisher() { }

    /** One source occurrence. Absent evidence stays absent; body may be null and is never invented. */
    public record Row(String conversationId, String sourceRecordId, String senderEvidence,
                      String recipientEvidence, long sentMillis, long receivedMillis,
                      String body, String attachmentMime, byte[] attachment,
                      boolean attachmentsKnownEmpty) {
        public Row(String conversationId, String sourceRecordId, String senderEvidence, String recipientEvidence,
                   long sentMillis, long receivedMillis, String body, String attachmentMime, byte[] attachment) {
            this(conversationId, sourceRecordId, senderEvidence, recipientEvidence, sentMillis, receivedMillis,
                    body, attachmentMime, attachment, false);
        }

        public Row {
            conversationId = identifier(conversationId, "conversationId");
            sourceRecordId = identifier(sourceRecordId, "sourceRecordId");
            senderEvidence = text(senderEvidence, "senderEvidence");
            recipientEvidence = text(recipientEvidence, "recipientEvidence");
            body = text(body, "body");
            attachmentMime = text(attachmentMime, "attachmentMime");
            if ((attachment == null) != (attachmentMime == null)) {
                throw new IllegalArgumentException("attachment and attachmentMime must both be present or absent");
            }
            if (attachmentsKnownEmpty && attachment != null) {
                throw new IllegalArgumentException("Known-empty evidence conflicts with present media");
            }
            if (attachment != null) {
                if (attachment.length > MAX_MEDIA_BYTES) throw new IllegalArgumentException("attachment exceeds media bound");
                attachment = attachment.clone();
            }
        }
        @Override public byte[] attachment() { return attachment == null ? null : attachment.clone(); }
        int media() { return attachment == null ? 0 : attachment.length; }
        byte[] mediaInternal() { return attachment; }
        @Override public boolean equals(Object other) {
            if (this == other) return true;
            if (!(other instanceof Row that)) return false;
            return sentMillis == that.sentMillis && receivedMillis == that.receivedMillis
                    && attachmentsKnownEmpty == that.attachmentsKnownEmpty
                    && Objects.equals(conversationId, that.conversationId)
                    && Objects.equals(sourceRecordId, that.sourceRecordId)
                    && Objects.equals(senderEvidence, that.senderEvidence)
                    && Objects.equals(recipientEvidence, that.recipientEvidence)
                    && Objects.equals(body, that.body)
                    && Objects.equals(attachmentMime, that.attachmentMime)
                    && Arrays.equals(attachment, that.attachment);
        }
        @Override public int hashCode() {
            int hash = Objects.hash(conversationId, sourceRecordId, senderEvidence, recipientEvidence,
                    sentMillis, receivedMillis, body, attachmentMime, attachmentsKnownEmpty);
            return 31 * hash + Arrays.hashCode(attachment);
        }
    }

    /** One authenticated source import. Bounds are enforced here and again at publication. */
    public record Batch(String format, String digest, List<Row> rows) {
        public Batch {
            format = checkFormat(format);
            checkDigest(digest);
            if (rows == null) throw new IllegalArgumentException("rows");
            if (rows.size() > MAX_RECORDS) throw new IllegalArgumentException("record count exceeds bound");
            List<Row> copy = new ArrayList<>(rows.size());
            long media = 0, text = 0;
            for (Row candidate : rows) {
                Row row = Objects.requireNonNull(candidate, "row");
                copy.add(row);
                media += row.media();
                text += utf8(row.conversationId()) + utf8(row.sourceRecordId())
                        + optionalUtf8(row.senderEvidence()) + optionalUtf8(row.recipientEvidence())
                        + optionalUtf8(row.body()) + optionalUtf8(row.attachmentMime());
            }
            if (media > MAX_TOTAL_MEDIA_BYTES) throw new IllegalArgumentException("media exceeds aggregate bound");
            if (text > MAX_TOTAL_TEXT_BYTES) throw new IllegalArgumentException("text exceeds aggregate bound");
            rows = Collections.unmodifiableList(copy);
        }
    }

    public static boolean publish(SQLiteDatabase db, VaultCrypto crypto, Batch batch,
            BooleanSupplier cancelled) throws IOException, GeneralSecurityException {
        return publish(db, crypto, batch, null, cancelled);
    }

    static boolean publish(SQLiteDatabase db, VaultCrypto crypto, Batch batch, SourceBinding binding,
            BooleanSupplier cancelled) throws IOException, GeneralSecurityException {
        return publish(db, crypto, batch, binding, null, cancelled);
    }

    static boolean publish(SQLiteDatabase db, VaultCrypto crypto, Batch batch, SourceBinding binding,
            ExportEvidence.Selected exportEvidence, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        return publish(db, crypto, batch, binding, exportEvidence, null, cancelled);
    }

    static boolean publish(SQLiteDatabase db, VaultCrypto crypto, Batch batch, SourceBinding binding,
            ExportEvidence.Selected exportEvidence, Map<String, String> displayNames,
            BooleanSupplier cancelled) throws IOException, GeneralSecurityException {
        if (db.inTransaction()) throw new IllegalStateException("Source publication must own its transaction");
        db.beginTransaction();
        try {
            boolean added = publishInTransaction(db, crypto, batch, binding, exportEvidence, displayNames, cancelled);
            db.setTransactionSuccessful();
            return added;
        } finally { db.endTransaction(); }
    }

    static boolean publishInTransaction(SQLiteDatabase db, VaultCrypto crypto, Batch batch, SourceBinding binding,
            ExportEvidence.Selected exportEvidence, Map<String,String> displayNames, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        Objects.requireNonNull(db, "db");
        Objects.requireNonNull(crypto, "crypto");
        Objects.requireNonNull(batch, "batch");
        Objects.requireNonNull(cancelled, "cancelled");
        if (db.getVersion() != 4) throw new IOException("Source publication requires archive version 4");
        if (!foreignKeysEnabled(db)) throw new IOException("Source publication requires foreign keys");
        if (!db.inTransaction()) throw new IllegalStateException("Source publication requires a transaction");
        checkCancelled(cancelled);

        String sourceToken = token(crypto, T_SOURCE, batch.format(), batch.digest());
        String identityToken = token(crypto, T_IDENTITY, batch.format(), batch.digest());
        Set<String> recordKeys = new HashSet<>();
        for (Row row : batch.rows()) {
            if (!recordKeys.add(recordKey(crypto, sourceToken, row.sourceRecordId()))) {
                throw new IOException("Duplicate source record ID");
            }
        }
        String commitment = commitment(crypto, batch);
        checkCancelled(cancelled);
        SortedMap<String, String> requestedNames = normalizeDisplayNames(displayNames);

        long existing = blobLength(db, "SELECT length(payload) FROM source_v3 WHERE token=?", sourceToken);
        if (existing >= 0) {
            if (existing > MAX_SEALED) throw new IOException("Source payload out of bounds");
            SourceHeader existingSource = sourceHeader(db, crypto, sourceToken, existing);
            boolean commitmentMatches = commitment.equals(existingSource.commitment);
            if (!commitmentMatches && batch.rows().stream().anyMatch(Row::attachmentsKnownEmpty)) {
                checkCancelled(cancelled);
                commitmentMatches = commitment(crypto, batch, false).equals(existingSource.commitment);
                checkCancelled(cancelled);
            }
            if (!batch.format().equals(existingSource.format) || !batch.digest().equals(existingSource.digest)
                    || batch.rows().size() != existingSource.count || !commitmentMatches) {
                throw new IOException("A different source is already published");
            }
            boolean bindingChange = binding != null && !binding.equals(existingSource.binding());
            if (bindingChange && existingSource.binding() != null) {
                SourceBinding previous = existingSource.binding();
                if (!previous.accountBinding().equals(binding.accountBinding())
                        || !Objects.equals(previous.legacySelfAci(), binding.legacySelfAci())
                        || previous.legacyProfileKey() != null) {
                    throw new IOException("Conflicting account evidence");
                }
            } else if (bindingChange) {
                if (exportEvidence != null && existingSource.binding() == null) return false;
                if (existingSource.displayNames() != null && !existingSource.displayNames().isEmpty()) return false;
            }
            SourceBinding effectiveBinding = bindingChange ? binding : existingSource.binding();
            SortedMap<String, String> names = requestedNames;
            if (names != null && effectiveBinding == null && !Legacy298Display.localNames(names)) names = null;
            ExportEvidence.Selected storedEvidence =
                    bindingChange ? exportEvidence : existingSource.exportEvidence();
            boolean namesChange = names != null && (existingSource.displayNames() == null || existingSource.displayNames().isEmpty());
            if (!bindingChange && !namesChange) return false;
            checkCancelled(cancelled);
            byte[] plain = encodeSource(batch, existingSource.commitment, effectiveBinding, storedEvidence,
                    namesChange ? names : existingSource.displayNames());
            if (namesChange && plain.length > MAX_ROW_PLAINTEXT) {
                Arrays.fill(plain, (byte) 0);
                namesChange = false;
                if (!bindingChange) return false;
                plain = encodeSource(batch, existingSource.commitment, effectiveBinding, storedEvidence, null);
            }
            byte[] sealedUpdate;
            try {
                sealedUpdate = crypto.encrypt(aad(S_SOURCE, sourceToken), plain);
            } finally {
                Arrays.fill(plain, (byte) 0);
            }
            ContentValues change = new ContentValues();
            change.put("payload", sealedUpdate);
            if (db.update("source_v3", change, "token=?", new String[]{sourceToken}) != 1)
                throw new IOException("Source missing during account update");
            checkCancelled(cancelled);
            return true;
        }
        checkCancelled(cancelled);
        checkArchiveBudget(db, batch.rows().size());
        SortedMap<String, String> insertNames = requestedNames;
        if (insertNames != null && binding == null && !Legacy298Display.localNames(insertNames)) insertNames = null;
        insert(db, "source_v3", sourceValues(sourceToken, identityToken, batch.rows().size(),
                sealSourceHeader(crypto, sourceToken, batch, commitment, binding, exportEvidence,
                        insertNames)));

        Set<String> chats = new HashSet<>();
        List<Row> batchRows = batch.rows();
        for (int ordinal = 0; ordinal < batchRows.size(); ordinal++) {
            Row row = batchRows.get(ordinal);
            checkCancelled(cancelled);
            String chatToken = token(crypto, T_CHAT, sourceToken, row.conversationId());
            if (chats.add(row.conversationId())) {
                byte[] chatPlain = encodeChat(row.conversationId());
                insert(db, "chat_v3", chatValues(chatToken,
                        crypto.encrypt(aad(S_CHAT, sourceToken, chatToken), chatPlain)));
                insert(db, "conversation_origin_v3", conversationOriginValues(sourceToken,
                        conversationKey(crypto, sourceToken, row.conversationId()), chatToken,
                        crypto.encrypt(aad(S_CONV, sourceToken, chatToken), chatPlain)));
            }
            String messageToken = token(crypto, T_MESSAGE, sourceToken, row.sourceRecordId());
            insert(db, "logical_message_v3", messageValues(messageToken, chatToken,
                    crypto.encrypt(aad(S_MESSAGE, sourceToken, chatToken, messageToken),
                            encodeMessage(row.sourceRecordId()))));
            byte[] originPlain = encodeOrigin(ordinal, row);
            if (originPlain.length > MAX_ROW_PLAINTEXT) throw new IOException("Row exceeds per-row plaintext bound");
            insert(db, "origin_v3", originValues(sourceToken,
                    recordKey(crypto, sourceToken, row.sourceRecordId()), messageToken,
                    crypto.encrypt(aad(S_ORIGIN, sourceToken, chatToken, messageToken), originPlain)));
        }
        checkCancelled(cancelled);
        checkArchiveBudget(db, 0);
        return true;
    }

    public static Batch read(SQLiteDatabase db, VaultCrypto crypto, String format, String digest)
            throws IOException, GeneralSecurityException {
        Objects.requireNonNull(db, "db");
        Objects.requireNonNull(crypto, "crypto");
        if (db.getVersion() != 4) throw new IOException("Source read requires archive version 4");
        String fmt = checkFormat(format);
        checkDigest(digest);
        String sourceToken = token(crypto, T_SOURCE, fmt, digest);

        long sourceLength = blobLength(db, "SELECT length(payload) FROM source_v3 WHERE token=?", sourceToken);
        if (sourceLength < 0) throw new IOException("Source not published");
        if (sourceLength > MAX_SEALED) throw new IOException("Source payload out of bounds");
        SourceHeader header = sourceHeader(db, crypto, sourceToken, sourceLength);
        if (!fmt.equals(header.format) || !digest.equals(header.digest))
            throw new IOException("Source identity mismatch");
        long recordCount = header.count;
        String commitment = header.commitment;

        long chatMax = blobLength(db, "SELECT MAX(length(c.payload)) FROM chat_v3 c"
                + " JOIN conversation_origin_v3 co ON co.chat_token=c.token WHERE co.source_token=?", sourceToken);
        if (chatMax > MAX_SEALED) throw new IOException("Chat payload out of bounds");
        long originMax = blobLength(db, "SELECT MAX(length(o.payload)) FROM origin_v3 o WHERE o.source_token=?", sourceToken);
        if (originMax > MAX_SEALED) throw new IOException("Origin payload out of bounds");

        List<Row> rows = new ArrayList<>((int) recordCount);
        Row[] ordered = new Row[(int) recordCount];
        boolean[] seen = new boolean[(int) recordCount];
        Map<String, String> chats = new HashMap<>();
        long text = 0, media = 0;
        try (Cursor cursor = db.rawQuery("SELECT o.local_key,o.payload,o.message_token,m.chat_token,c.payload"
                + " FROM origin_v3 o JOIN logical_message_v3 m ON m.token=o.message_token"
                + " JOIN chat_v3 c ON c.token=m.chat_token WHERE o.source_token=?",
                new String[]{sourceToken})) {
            while (cursor.moveToNext()) {
                String localKey = cursor.getString(0);
                byte[] sealedOrigin = cursor.getBlob(1);
                String messageToken = cursor.getString(2);
                String chatToken = cursor.getString(3);
                byte[] sealedChat = cursor.getBlob(4);
                if (sealedOrigin == null || sealedOrigin.length > MAX_SEALED) throw new IOException("Origin payload out of bounds");
                if (sealedChat == null || sealedChat.length > MAX_SEALED) throw new IOException("Chat payload out of bounds");
                String conversationId = chats.get(chatToken);
                if (conversationId == null) {
                    Payload chat = new Payload(crypto.decrypt(aad(S_CHAT, sourceToken, chatToken), sealedChat));
                    chat.magic();
                    conversationId = chat.text();
                    chat.end();
                    if (!chatToken.equals(token(crypto, T_CHAT, sourceToken, conversationId))) {
                        throw new IOException("Chat token mismatch");
                    }
                    chats.put(chatToken, conversationId);
                }
                DecodedOrigin decoded = decodeOrigin(conversationId, crypto.decrypt(
                        aad(S_ORIGIN, sourceToken, chatToken, messageToken), sealedOrigin));
                Row row = decoded.row;
                int ordinal = decoded.ordinal;
                if (!localKey.equals(recordKey(crypto, sourceToken, row.sourceRecordId()))) {
                    throw new IOException("Origin key mismatch");
                }
                if (!messageToken.equals(token(crypto, T_MESSAGE, sourceToken, row.sourceRecordId()))) {
                    throw new IOException("Message token mismatch");
                }
                text += utf8(row.conversationId()) + utf8(row.sourceRecordId())
                        + optionalUtf8(row.senderEvidence()) + optionalUtf8(row.recipientEvidence())
                        + optionalUtf8(row.body()) + optionalUtf8(row.attachmentMime());
                media += row.media();
                if (text > MAX_TOTAL_TEXT_BYTES) throw new IOException("Text exceeds aggregate bound");
                if (media > MAX_TOTAL_MEDIA_BYTES) throw new IOException("Media exceeds aggregate bound");
                if (ordinal < 0 || ordinal >= recordCount) throw new IOException("Origin ordinal out of range");
                if (seen[ordinal]) throw new IOException("Duplicate origin ordinal");
                seen[ordinal] = true;
                ordered[ordinal] = row;
            }
        }
        for (int i = 0; i < ordered.length; i++) {
            if (ordered[i] == null) throw new IOException("Origin ordinal range incomplete");
            rows.add(ordered[i]);
        }
        Batch batch = new Batch(fmt, digest, rows);
        if (!commitment.equals(commitment(crypto, batch))) throw new IOException("Source commitment mismatch");
        return batch;
    }

    private static void checkArchiveBudget(SQLiteDatabase db, int incoming) throws IOException {
        try (Cursor counts = db.rawQuery("SELECT count(*),coalesce(sum(record_count),0) FROM source_v3", null);
             Cursor sizes = db.rawQuery("SELECT coalesce(sum(length(payload)),0) FROM origin_v3", null)) {
            if (!counts.moveToFirst() || !sizes.moveToFirst()
                    || counts.getLong(0) > 32 || (incoming > 0 && counts.getLong(0) == 32)
                    || counts.getLong(1) > 20_000L - incoming || sizes.getLong(0) > (24L << 20)) {
                throw new IOException("Retained archive limit exceeded");
            }
        }
    }

    record SourceBinding(String accountBinding, String legacySelfAci, ExportEvidence.ProfileKey legacyProfileKey) {
        SourceBinding(String accountBinding, String legacySelfAci) {
            this(accountBinding, legacySelfAci, null);
        }
    }
    record SourceHeader(String format, String digest, long count, String commitment, SourceBinding binding,
                        ExportEvidence.Selected exportEvidence, Map<String, String> displayNames) {
        SourceHeader(String format, String digest, long count, String commitment, SourceBinding binding,
                ExportEvidence.Selected exportEvidence) {
            this(format, digest, count, commitment, binding, exportEvidence, null);
        }
    }

    static List<SourceHeader> headers(SQLiteDatabase db, VaultCrypto crypto)
            throws IOException, GeneralSecurityException {
        if (db.getVersion() != 4) throw new IOException("Source read requires archive version 4");
        checkArchiveBudget(db, 0);
        List<SourceHeader> headers = new ArrayList<>();
        try (Cursor rows = db.rawQuery(
                "SELECT token,length(payload),record_count FROM source_v3 ORDER BY token LIMIT 33", null)) {
            while (rows.moveToNext()) {
                if (headers.size() == 32) throw new IOException("Too many retained backup sources");
                SourceHeader header = sourceHeader(db, crypto, rows.getString(0), rows.getLong(1));
                if (rows.getLong(2) != header.count) throw new IOException("Source count mismatch");
                headers.add(header);
            }
        }
        return headers;
    }

    private static SourceHeader sourceHeader(SQLiteDatabase db, VaultCrypto crypto, String token, long length)
            throws IOException, GeneralSecurityException {
        if (length < 28 || length > MAX_SEALED) throw new IOException("Source payload out of bounds");
        byte[] sealed = readBlob(db, "SELECT payload FROM source_v3 WHERE token=?", token);
        if (sealed.length != length) throw new IOException("Source payload changed during read");
        return openSourceHeader(crypto, token, sealed);
    }

    static SourceHeader openSourceHeader(VaultCrypto crypto, String token, byte[] sealed)
            throws IOException, GeneralSecurityException {
        if (sealed == null || sealed.length < 28 || sealed.length > MAX_SEALED) {
            throw new IOException("Source payload out of bounds");
        }
        byte[] clear = crypto.decrypt(aad(S_SOURCE, token), sealed);
        try {
            return decodeSource(crypto, token, clear);
        } finally {
            Arrays.fill(clear, (byte) 0);
        }
    }

    private static SourceHeader decodeSource(VaultCrypto crypto, String token, byte[] clear)
            throws IOException, GeneralSecurityException {
        Payload in = new Payload(clear);
        int sourceVersion = in.sourceVersion();
        if (sourceVersion == SOURCE_VERSION_WITH_NAMES) {
            return decodeNamedSource(crypto, token, in);
        }
        return decodeSourceFields(crypto, token, in, sourceVersion);
    }

    private static SourceHeader decodeNamedSource(VaultCrypto crypto, String token, Payload in)
            throws IOException, GeneralSecurityException {
        byte[] inner = in.boundedBytes(MAX_ROW_PLAINTEXT);
        SourceHeader base;
        try {
            Payload innerPayload = new Payload(inner);
            int innerVersion = innerPayload.sourceVersion();
            if (innerVersion == SOURCE_VERSION_WITH_NAMES) {
                throw new IOException("Nested source names envelope");
            }
            base = decodeSourceFields(crypto, token, innerPayload, innerVersion);
        } finally {
            Arrays.fill(inner, (byte) 0);
        }
        Map<String, String> names = readDisplayNames(in);
        validateDisplayScope(base.format(), base.binding(), names);
        in.end();
        return new SourceHeader(base.format(), base.digest(), base.count(), base.commitment(),
                base.binding(), base.exportEvidence(),
                names.isEmpty() ? null : Collections.unmodifiableMap(names));
    }

    private static SourceHeader decodeSourceFields(VaultCrypto crypto, String token, Payload in,
            int sourceVersion) throws IOException, GeneralSecurityException {
        String format = in.text();
        String digest = in.text();
        long count = in.readLong();
        String commitment = in.text();
        SourceBinding binding = null;
        ExportEvidence.Selected exportEvidence = null;
        if (sourceVersion == VERSION) {
            if (in.hasRemaining()) binding = new SourceBinding(in.text(), in.optionalText());
        } else if (sourceVersion == SOURCE_VERSION_WITH_LEGACY_PROFILE) {
            if (!LEGACY_BACKUP.equals(format)) throw new IOException("Invalid legacy profile source");
            String account = in.text(), owner = in.text();
            byte[] bytes = in.boundedBytes(32);
            try {
                if (bytes.length != 32) throw new IOException("Invalid legacy profile length");
                binding = new SourceBinding(account, owner, new ExportEvidence.ProfileKey(okio.ByteString.of(bytes)));
            } finally {
                Arrays.fill(bytes, (byte) 0);
            }
        } else {
            if (!MODERN_ONDEVICE_BACKUP.equals(format) || count <= 0 || count > MAX_RECORDS
                    || in.readUnsignedByte() != 1) throw new IOException("Invalid source evidence envelope");
            binding = new SourceBinding(in.text(), null);
            byte[] evidence = in.boundedBytes(ExportSourceEvidence.MAX_BYTES);
            try {
                exportEvidence = ExportSourceEvidence.decode(evidence, digest, (int) count);
            } finally {
                Arrays.fill(evidence, (byte) 0);
            }
        }
        in.end();
        if (!(LEGACY_BACKUP.equals(format) || MODERN_ONDEVICE_BACKUP.equals(format))
                || !SHA256.matcher(digest).matches() || !SHA256.matcher(commitment).matches()
                || count < 0 || count > MAX_RECORDS || !token.equals(token(crypto, T_SOURCE, format, digest)))
            throw new IOException("Invalid source identity");
        if (binding != null && (!SHA256.matcher(binding.accountBinding).matches()
                || (LEGACY_BACKUP.equals(format) ? binding.legacySelfAci == null
                || !binding.legacySelfAci.matches("[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
                : binding.legacySelfAci != null))) throw new IOException("Invalid account evidence");
        return new SourceHeader(format, digest, count, commitment, binding, exportEvidence);
    }

    static java.util.Optional<ExportEvidence.Selected> readExportEvidence(SQLiteDatabase db, VaultCrypto crypto,
            String format, String digest) throws IOException, GeneralSecurityException {
        String token = token(crypto, T_SOURCE, format, digest);
        long length = blobLength(db, "SELECT length(payload) FROM source_v3 WHERE token=?", token);
        if (length < 0) throw new IOException("Source absent from the archive");
        SourceHeader header = sourceHeader(db, crypto, token, length);
        if (header.exportEvidence() == null) return java.util.Optional.empty();
        matchExportRows(read(db, crypto, format, digest), header.exportEvidence());
        return java.util.Optional.of(header.exportEvidence());
    }

    private static String commitment(VaultCrypto crypto, Batch batch)
            throws IOException, GeneralSecurityException {
        return commitment(crypto, batch, true);
    }

    private static String commitment(VaultCrypto crypto, Batch batch, boolean includeAttachmentProof)
            throws IOException, GeneralSecurityException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(buffer);
        writeText(out, batch.format());
        writeText(out, batch.digest());
        out.writeInt(batch.rows().size());
        for (Row row : batch.rows()) {
            writeText(out, crypto.token(encodeOriginContent(row, includeAttachmentProof)));
        }
        out.flush();
        return crypto.token(buffer.toByteArray());
    }

    static byte[] sealSourceHeader(VaultCrypto crypto, String token, Batch batch, String commitment,
            SourceBinding binding, ExportEvidence.Selected exportEvidence)
            throws IOException, GeneralSecurityException {
        return sealSourceHeader(crypto, token, batch, commitment, binding, exportEvidence, null);
    }

    static byte[] sealSourceHeader(VaultCrypto crypto, String token, Batch batch, String commitment,
            SourceBinding binding, ExportEvidence.Selected exportEvidence,
            Map<String, String> displayNames) throws IOException, GeneralSecurityException {
        byte[] sourcePlain = encodeSourceBounded(batch, commitment, binding, exportEvidence, displayNames);
        try {
            if (sourcePlain.length > MAX_ROW_PLAINTEXT) throw new IOException("Source payload exceeds bound");
            return crypto.encrypt(aad(S_SOURCE, token), sourcePlain);
        } finally {
            Arrays.fill(sourcePlain, (byte) 0);
        }
    }

    private static byte[] encodeSourceBounded(Batch batch, String commitment, SourceBinding binding,
            ExportEvidence.Selected exportEvidence, Map<String, String> displayNames) throws IOException {
        byte[] plain = encodeSource(batch, commitment, binding, exportEvidence, displayNames);
        if (displayNames != null && plain.length > MAX_ROW_PLAINTEXT) {
            Arrays.fill(plain, (byte) 0);
            plain = encodeSource(batch, commitment, binding, exportEvidence, null);
        }
        return plain;
    }

    private static byte[] encodeSource(Batch batch, String commitment, SourceBinding binding) throws IOException {
        return encodeSource(batch, commitment, binding, null);
    }

    private static byte[] encodeSource(Batch batch, String commitment, SourceBinding binding,
            ExportEvidence.Selected exportEvidence) throws IOException {
        if (exportEvidence != null && (!MODERN_ONDEVICE_BACKUP.equals(batch.format())
                || binding == null || binding.legacySelfAci() != null)) {
            throw new IOException("Export evidence requires an authenticated modern source binding");
        }
        boolean legacyProfile = binding != null && binding.legacyProfileKey() != null;
        if (legacyProfile && (!LEGACY_BACKUP.equals(batch.format()) || binding.legacySelfAci() == null)) {
            throw new IOException("Profile key requires a verified legacy account");
        }
        byte[] evidence = exportEvidence == null ? null
                : ExportSourceEvidence.encode(exportEvidence, batch.digest(), batch.rows().size());
        WipedOutput buffer = new WipedOutput();
        try {
            if (exportEvidence != null) matchExportRows(batch, exportEvidence);
            DataOutputStream out = new DataOutputStream(buffer);
            out.writeInt(MAGIC);
            out.writeByte(legacyProfile ? SOURCE_VERSION_WITH_LEGACY_PROFILE
                    : evidence == null ? VERSION : SOURCE_VERSION_WITH_EVIDENCE);
            writeText(out, batch.format());
            writeText(out, batch.digest());
            out.writeLong(batch.rows().size());
            writeText(out, commitment);
            if (evidence != null) {
                out.writeByte(1);
                writeText(out, binding.accountBinding());
                out.writeInt(evidence.length);
                out.write(evidence);
            } else if (legacyProfile) {
                writeText(out, binding.accountBinding());
                writeText(out, binding.legacySelfAci());
                out.writeInt(binding.legacyProfileKey().bytes().size());
                binding.legacyProfileKey().bytes().write(out);
            } else if (binding != null) {
                writeText(out, binding.accountBinding());
                writeOptionalText(out, binding.legacySelfAci());
            }
            out.flush();
            return buffer.toByteArray();
        } finally {
            if (evidence != null) Arrays.fill(evidence, (byte) 0);
            buffer.clear();
        }
    }

    private static byte[] encodeSource(Batch batch, String commitment, SourceBinding binding,
            ExportEvidence.Selected exportEvidence, Map<String, String> displayNames) throws IOException {
        SortedMap<String, String> names = normalizeDisplayNames(displayNames);
        if (names == null) return encodeSource(batch, commitment, binding, exportEvidence);
        validateDisplayScope(batch.format(), binding, names);
        byte[] base = encodeSource(batch, commitment, binding, exportEvidence);
        WipedOutput buffer = new WipedOutput();
        try {
            DataOutputStream out = new DataOutputStream(buffer);
            out.writeInt(MAGIC);
            out.writeByte(SOURCE_VERSION_WITH_NAMES);
            out.writeInt(base.length);
            out.write(base);
            out.writeInt(names.size());
            for (Map.Entry<String, String> entry : names.entrySet()) {
                writeText(out, entry.getKey());
                writeText(out, entry.getValue());
            }
            out.flush();
            return buffer.toByteArray();
        } finally {
            Arrays.fill(base, (byte) 0);
            buffer.clear();
        }
    }

    private static void validateDisplayScope(String format, SourceBinding binding, Map<String, String> names)
            throws IOException {
        if (Legacy298Display.localNames(names)) {
            if (!LEGACY_BACKUP.equals(format) || binding != null) throw new IOException("Invalid local display scope");
            String count = names.get(Legacy298Display.OMITTED_MEDIA);
            if (!count.matches("[0-9]{1,5}")) throw new IOException("Invalid omitted media count");
        } else if (binding == null || names.keySet().stream().anyMatch(Legacy298Display::validKey)) {
            throw new IOException("Invalid display scope");
        }
    }

    private static SortedMap<String, String> normalizeDisplayNames(Map<String, String> displayNames)
            throws IOException {
        if (displayNames == null || displayNames.isEmpty()) return null;
        if (displayNames.size() > MAX_DISPLAY_NAME_ENTRIES) return null;
        TreeMap<String, String> names = new TreeMap<>();
        long aggregate = 0;
        for (Map.Entry<String, String> entry : displayNames.entrySet()) {
            String aci = entry.getKey();
            String name = entry.getValue();
            if (aci == null || name == null) throw new IOException("Invalid display name");
            String canonical = aci.toLowerCase(Locale.ROOT);
            if (!CANONICAL_ACI.matcher(canonical).matches() && !Legacy298Display.validKey(canonical)) {
                throw new IOException("Invalid display name key");
            }
            int nameLength = name.getBytes(StandardCharsets.UTF_8).length;
            if (nameLength > MAX_DISPLAY_NAME_BYTES) return null;
            if (names.put(canonical, name) != null) {
                throw new IOException("Duplicate display name key");
            }
            aggregate += canonical.length() + nameLength;
            if (aggregate > MAX_DISPLAY_NAMES_AGGREGATE) return null;
        }
        return names;
    }

    private static Map<String, String> readDisplayNames(Payload in) throws IOException {
        int count = in.readInt();
        if (count < 0 || count > MAX_DISPLAY_NAME_ENTRIES) {
            throw new IOException("Display names out of bounds");
        }
        Map<String, String> names = new LinkedHashMap<>();
        long aggregate = 0;
        for (int i = 0; i < count; i++) {
            String aci = in.text();
            String name = in.text();
            String canonical = aci.toLowerCase(Locale.ROOT);
            if (!CANONICAL_ACI.matcher(canonical).matches() && !Legacy298Display.validKey(canonical)) {
                throw new IOException("Invalid display name key");
            }
            int nameLength = name.getBytes(StandardCharsets.UTF_8).length;
            if (nameLength > MAX_DISPLAY_NAME_BYTES) {
                throw new IOException("Display name out of bounds");
            }
            aggregate += canonical.length() + nameLength;
            if (aggregate > MAX_DISPLAY_NAMES_AGGREGATE) {
                throw new IOException("Display names out of bounds");
            }
            if (names.put(canonical, name) != null) {
                throw new IOException("Duplicate display name key");
            }
        }
        return names;
    }

    private static final class WipedOutput extends ByteArrayOutputStream {
        void clear() { Arrays.fill(buf, (byte) 0); }
    }

    private static void matchExportRows(Batch batch, ExportEvidence.Selected evidence) throws IOException {
        if (!batch.digest().equals(evidence.sourceDigest()) || batch.rows().size() != evidence.items().size()) {
            throw new IOException("Source projection does not match the archive rows");
        }
        var aci = java.nio.ByteBuffer.wrap(evidence.contact().aci().toByteArray());
        var id = new java.util.UUID(aci.getLong(), aci.getLong());
        String peer = "recipient:" + evidence.contact().id() + ",aci=" + id;
        String self = "self:source:" + batch.digest() + ":recipient:" + evidence.self().id();
        String chat = "chat:" + evidence.chat().id();
        for (int i = 0; i < batch.rows().size(); i++) {
            Row row = batch.rows().get(i);
            ExportEvidence.ItemRef item = evidence.items().get(i);
            boolean outgoing = item.direction() == ExportEvidence.Direction.OUTGOING;
            if (!chat.equals(row.conversationId()) || !("item:" + (4 + i)).equals(row.sourceRecordId())
                    || !(outgoing ? self : peer).equals(row.senderEvidence())
                    || !(outgoing ? peer : self).equals(row.recipientEvidence())
                    || row.sentMillis() != item.dateSent() || row.receivedMillis() != item.dateReceived()) {
                throw new IOException("Source projection diverges from the retained message references");
            }
        }
    }

    private static byte[] encodeChat(String conversationId) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(buffer);
        out.writeInt(MAGIC);
        out.writeByte(VERSION);
        writeText(out, conversationId);
        out.flush();
        return buffer.toByteArray();
    }

    private static byte[] encodeMessage(String sourceRecordId) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(buffer);
        out.writeInt(MAGIC);
        out.writeByte(VERSION);
        writeText(out, sourceRecordId);
        out.flush();
        return buffer.toByteArray();
    }

    private static byte[] encodeOrigin(int ordinal, Row row) throws IOException {
        if (ordinal < 0 || ordinal >= MAX_RECORDS) throw new IOException("Ordinal out of range");
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(buffer);
        out.writeInt(MAGIC);
        out.writeByte(row.attachmentsKnownEmpty() ? ORIGIN_VERSION_WITH_KNOWN_EMPTY_ATTACHMENTS : VERSION);
        out.writeInt(ordinal);
        writeOriginContent(out, row);
        out.flush();
        return buffer.toByteArray();
    }

    private static byte[] encodeOriginContent(Row row, boolean includeAttachmentProof) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(buffer);
        out.writeInt(MAGIC);
        out.writeByte(includeAttachmentProof && row.attachmentsKnownEmpty()
                ? ORIGIN_VERSION_WITH_KNOWN_EMPTY_ATTACHMENTS : VERSION);
        writeOriginContent(out, row);
        out.flush();
        return buffer.toByteArray();
    }

    private static void writeOriginContent(DataOutputStream out, Row row) throws IOException {
        writeText(out, row.conversationId());
        writeText(out, row.sourceRecordId());
        writeOptionalText(out, row.senderEvidence());
        writeOptionalText(out, row.recipientEvidence());
        out.writeLong(row.sentMillis());
        out.writeLong(row.receivedMillis());
        writeOptionalText(out, row.body());
        writeOptionalText(out, row.attachmentMime());
        writeOptionalBytes(out, row.mediaInternal());
    }

    private static DecodedOrigin decodeOrigin(String conversationId, byte[] plain) throws IOException {
        Payload in = new Payload(plain);
        int version = in.readVersion();
        if (version != VERSION && version != ORIGIN_VERSION_WITH_KNOWN_EMPTY_ATTACHMENTS) {
            throw new IOException("Unsupported origin envelope version");
        }
        int ordinal = in.readInt();
        String storedConversation = in.text();
        String sourceRecordId = in.text();
        String sender = in.optionalText();
        String recipient = in.optionalText();
        long sent = in.readLong();
        long received = in.readLong();
        String body = in.optionalText();
        String mime = in.optionalText();
        byte[] attachment = in.optionalBytes();
        in.end();
        if (!conversationId.equals(storedConversation)) throw new IOException("Conversation mismatch");
        try {
            return new DecodedOrigin(ordinal,
                    new Row(conversationId, sourceRecordId, sender, recipient, sent, received, body, mime, attachment,
                            version == ORIGIN_VERSION_WITH_KNOWN_EMPTY_ATTACHMENTS));
        } catch (IllegalArgumentException failure) {
            throw new IOException("Invalid origin payload", failure);
        }
    }

    private static final class DecodedOrigin {
        final int ordinal;
        final Row row;
        DecodedOrigin(int ordinal, Row row) {
            this.ordinal = ordinal;
            this.row = row;
        }
    }

    private static ContentValues sourceValues(String token, String identity, long count, byte[] payload) {
        ContentValues values = new ContentValues();
        values.put("token", token);
        values.put("identity_token", identity);
        values.put("record_count", count);
        values.put("payload", payload);
        return values;
    }

    private static ContentValues chatValues(String token, byte[] payload) {
        ContentValues values = new ContentValues();
        values.put("token", token);
        values.put("payload", payload);
        return values;
    }

    private static ContentValues messageValues(String token, String chat, byte[] payload) {
        ContentValues values = new ContentValues();
        values.put("token", token);
        values.put("chat_token", chat);
        values.put("payload", payload);
        return values;
    }

    private static ContentValues conversationOriginValues(String source, String key, String chat, byte[] payload) {
        ContentValues values = new ContentValues();
        values.put("source_token", source);
        values.put("local_key", key);
        values.put("chat_token", chat);
        values.put("payload", payload);
        return values;
    }

    private static ContentValues originValues(String source, String key, String message, byte[] payload) {
        ContentValues values = new ContentValues();
        values.put("source_token", source);
        values.put("local_key", key);
        values.put("message_token", message);
        values.putNull("candidate_token");
        values.put("payload", payload);
        return values;
    }

    private static void insert(SQLiteDatabase db, String table, ContentValues values) throws IOException {
        if (db.insertOrThrow(table, null, values) < 0) throw new IOException("Insert failed: " + table);
    }

    private static boolean foreignKeysEnabled(SQLiteDatabase db) {
        try (Cursor cursor = db.rawQuery("PRAGMA foreign_keys", null)) {
            return cursor.moveToFirst() && cursor.getInt(0) == 1;
        }
    }

    private static long blobLength(SQLiteDatabase db, String sql, String... args) {
        try (Cursor cursor = db.rawQuery(sql, args)) {
            if (!cursor.moveToFirst() || cursor.isNull(0)) return -1;
            return cursor.getLong(0);
        }
    }

    private static byte[] readBlob(SQLiteDatabase db, String sql, String... args) throws IOException {
        try (Cursor cursor = db.rawQuery(sql, args)) {
            if (!cursor.moveToFirst() || cursor.isNull(0)) throw new IOException("Missing source payload");
            byte[] value = cursor.getBlob(0);
            if (value == null) throw new IOException("Missing source payload");
            return value;
        }
    }

    private static void checkCancelled(BooleanSupplier cancelled) throws IOException {
        if (cancelled.getAsBoolean() || Thread.currentThread().isInterrupted()) {
            throw new IOException("Source publication cancelled");
        }
    }

    private static String token(VaultCrypto crypto, String label, String... parts)
            throws IOException, GeneralSecurityException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(buffer);
        writeText(out, label);
        for (String part : parts) writeText(out, part);
        out.flush();
        return crypto.token(buffer.toByteArray());
    }

    private static String conversationKey(VaultCrypto crypto, String source, String conversationId)
            throws IOException, GeneralSecurityException {
        return token(crypto, T_CKEY, source, conversationId);
    }

    private static String recordKey(VaultCrypto crypto, String source, String sourceRecordId)
            throws IOException, GeneralSecurityException {
        return token(crypto, T_OKEY, source, sourceRecordId);
    }

    private static String aad(String label, String... parts) {
        StringBuilder builder = new StringBuilder(label);
        for (String part : parts) builder.append('|').append(part.length()).append(':').append(part);
        return builder.toString();
    }

    private static void writeText(DataOutputStream out, String value) throws IOException {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_TEXT_BYTES) throw new IOException("Text field out of bounds");
        out.writeInt(bytes.length);
        out.write(bytes);
    }

    private static void writeOptionalText(DataOutputStream out, String value) throws IOException {
        out.writeBoolean(value != null);
        if (value != null) writeText(out, value);
    }

    private static void writeOptionalBytes(DataOutputStream out, byte[] value) throws IOException {
        out.writeBoolean(value != null);
        if (value == null) return;
        if (value.length > MAX_MEDIA_BYTES) throw new IOException("Media field out of bounds");
        out.writeInt(value.length);
        out.write(value);
    }

    private static String identifier(String value, String name) {
        if (value == null || value.isEmpty()) throw new IllegalArgumentException(name + " must be nonempty");
        if (utf8(value) > MAX_TEXT_BYTES) throw new IllegalArgumentException(name + " exceeds text bound");
        return value;
    }

    private static String text(String value, String name) {
        if (value == null) return null;
        if (utf8(value) > MAX_TEXT_BYTES) throw new IllegalArgumentException(name + " exceeds text bound");
        return value;
    }

    private static String checkFormat(String format) {
        if (LEGACY_BACKUP.equals(format) || MODERN_ONDEVICE_BACKUP.equals(format)) return format;
        throw new IllegalArgumentException("Unsupported source format");
    }

    private static void checkDigest(String digest) {
        if (digest == null || !SHA256.matcher(digest).matches()) {
            throw new IllegalArgumentException("digest must be lowercase SHA-256");
        }
    }

    private static long optionalUtf8(String value) { return value == null ? 0 : utf8(value); }

    private static long utf8(String value) {
        long total = 0;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x80) total += 1;
            else if (c < 0x800) total += 2;
            else if (Character.isHighSurrogate(c) && i + 1 < value.length()
                    && Character.isLowSurrogate(value.charAt(i + 1))) { total += 4; i++; }
            else total += 3;
        }
        return total;
    }

    private static final class Payload {
        private final DataInputStream in;
        Payload(byte[] plain) { in = new DataInputStream(new ByteArrayInputStream(plain)); }
        void magic() throws IOException {
            if (readVersion() != VERSION) throw new IOException("Bad envelope version");
        }
        int sourceVersion() throws IOException {
            int version = readVersion();
            if (version != VERSION && version != SOURCE_VERSION_WITH_EVIDENCE
                    && version != SOURCE_VERSION_WITH_NAMES && version != SOURCE_VERSION_WITH_LEGACY_PROFILE) {
                throw new IOException("Unsupported source envelope version");
            }
            return version;
        }
        private int readVersion() throws IOException {
            if (in.readInt() != MAGIC) throw new IOException("Bad envelope magic");
            return in.readUnsignedByte();
        }
        int readUnsignedByte() throws IOException { return in.readUnsignedByte(); }
        byte[] boundedBytes(int max) throws IOException {
            int length = in.readInt();
            if (length < 0 || length > max || length > in.available()) {
                throw new IOException("Source evidence length out of bounds");
            }
            byte[] value = new byte[length];
            in.readFully(value);
            return value;
        }
        String text() throws IOException {
            int length = in.readInt();
            if (length < 0 || length > MAX_TEXT_BYTES) throw new IOException("Text field out of bounds");
            byte[] value = new byte[length];
            in.readFully(value);
            return new String(value, StandardCharsets.UTF_8);
        }
        String optionalText() throws IOException { return in.readBoolean() ? text() : null; }
        byte[] optionalBytes() throws IOException {
            if (!in.readBoolean()) return null;
            int length = in.readInt();
            if (length < 0 || length > MAX_MEDIA_BYTES) throw new IOException("Media field out of bounds");
            byte[] value = new byte[length];
            in.readFully(value);
            return value;
        }
        long readLong() throws IOException { return in.readLong(); }
        int readInt() throws IOException { return in.readInt(); }
        boolean hasRemaining() throws IOException { return in.available() != 0; }
        void end() throws IOException {
            if (in.read() != -1) throw new IOException("Trailing envelope bytes");
        }
    }
}
