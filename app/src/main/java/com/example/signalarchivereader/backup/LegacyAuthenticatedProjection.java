package com.example.signalarchivereader.backup;

import java.io.ByteArrayOutputStream;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.DigestInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Authenticated, typed, read-only projection over one legacy Signal backup.
 *
 * <p>The caller's {@link InputStream} is wrapped in a non-closing
 * {@link FilterInputStream} and a {@link DigestInputStream}, so closing the
 * parser cannot close the caller's stream and every byte read contributes to the
 * SHA-256 of the source. Bytes are hashed exactly through the end marker; a
 * successful read implies the stream ended precisely at the authenticated end
 * marker.
 *
 * <p>Only the four DDLs pinned by {@link StrictLegacySqlProjection.SchemaSpec}
 * and their matching full-row INSERTs are accepted. SQL is projected, never
 * executed. Binaries are streamed exactly once through the authenticated
 * {@link SignalBackupInput#readBinaryTo}; only {@code ATTACHMENT} is allowed
 * here. The aggregate media budget is enforced monotonically before each binary
 * is read or allocated, so an over-budget frame is left unread. Observed source
 * actor links are retained verbatim, including when the referenced recipient's
 * ACI is null; no self identity is inferred. No SQL, source value or passphrase
 * is logged.
 */
public final class LegacyAuthenticatedProjection {

    public static final int EXPECTED_DATABASE_VERSION = 332;
    public static final int MAX_RECIPIENTS = 10_000;
    public static final int MAX_THREADS = 10_000;
    public static final int MAX_MESSAGES = 10_000;
    public static final int MAX_ATTACHMENTS = 10_000;
    public static final int MAX_ATTACHMENT_BYTES = 1 << 20;
    public static final long MAX_TOTAL_ATTACHMENT_BYTES = 8L << 20;
    public static final long MAX_FRAMES = 20_000_000L;

    private static final String RECIPIENT_DDL =
            "CREATE TABLE recipient (_id INTEGER PRIMARY KEY, e164 TEXT, aci TEXT)";
    private static final String PROFILE_RECIPIENT_DDL =
            "CREATE TABLE recipient (_id INTEGER PRIMARY KEY, e164 TEXT, aci TEXT,"
            + " system_given_name TEXT, system_family_name TEXT,"
            + " profile_given_name TEXT, profile_family_name TEXT)";
    private static final int MAX_RECIPIENT_NAME_CHARS = 256;
    private static final String THREAD_DDL =
            "CREATE TABLE thread (_id INTEGER PRIMARY KEY, recipient_id INTEGER)";
    private static final String MESSAGE_DDL =
            "CREATE TABLE message (_id INTEGER PRIMARY KEY, date_sent INTEGER, date_received INTEGER,"
            + " type INTEGER, thread_id INTEGER, body TEXT, from_recipient_id INTEGER,"
            + " to_recipient_id INTEGER)";
    private static final String ATTACHMENT_DDL =
            "CREATE TABLE attachment (_id INTEGER PRIMARY KEY, message_id INTEGER,"
            + " content_type TEXT, data_size INTEGER, file_name TEXT)";

    private static final Pattern CANONICAL_UUID = Pattern.compile(
            "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");

    private LegacyAuthenticatedProjection() { }

    /** Authenticated compact source needs the streaming dialect for this media. */
    public static final class StreamRequired extends IOException {
        public StreamRequired(String message) { super(message); }
    }

    public static Snapshot read(InputStream source, String passphrase) throws IOException {
        return readSnapshot(source, passphrase, false).snapshot();
    }

    public static VerifiedSnapshot readWithOwnerEvidence(InputStream source, String passphrase) throws IOException {
        return readSnapshot(source, passphrase, true);
    }

    private static VerifiedSnapshot readSnapshot(InputStream source, String passphrase,
                                                  boolean capturePool) throws IOException {
        if (source == null) throw new IllegalArgumentException("source");
        if (passphrase == null) throw new IllegalArgumentException("passphrase");

        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException failure) {
            throw new IllegalStateException("SHA-256 unavailable", failure);
        }
        NonClosingInputStream nonClosing = new NonClosingInputStream(source);
        DigestInputStream digesting = new DigestInputStream(nonClosing, digest);

        StrictLegacySqlProjection projection = new StrictLegacySqlProjection(
                EXPECTED_DATABASE_VERSION,
                new StrictLegacySqlProjection.SchemaSpec("recipient", RECIPIENT_DDL,
                        Arrays.asList("_id", "e164", "aci"),
                        PROFILE_RECIPIENT_DDL,
                        Arrays.asList("_id", "e164", "aci", "system_given_name",
                                "system_family_name", "profile_given_name",
                                "profile_family_name")),
                new StrictLegacySqlProjection.SchemaSpec("thread", THREAD_DDL,
                        Arrays.asList("_id", "recipient_id")),
                new StrictLegacySqlProjection.SchemaSpec("message", MESSAGE_DDL,
                        Arrays.asList("_id", "date_sent", "date_received", "type", "thread_id",
                                "body", "from_recipient_id", "to_recipient_id")),
                new StrictLegacySqlProjection.SchemaSpec("attachment", ATTACHMENT_DDL,
                        Arrays.asList("_id", "message_id", "content_type", "data_size",
                                "file_name")));
        projection.enableRichLayout(
                new StrictLegacySqlProjection.RichSchemaSpec("recipient",
                        Arrays.asList("_id", "e164", "aci", "system_given_name",
                                "system_family_name", "profile_given_name",
                                "profile_family_name", "profile_key"),
                        legacyRichTypes(
                                "_id", "INTEGER", "e164", "TEXT", "aci", "TEXT",
                                "system_given_name", "TEXT",
                                "system_family_name", "TEXT",
                                "profile_given_name", "TEXT",
                                "profile_family_name", "TEXT", "profile_key", "TEXT"), "profile_key"),
                new StrictLegacySqlProjection.RichSchemaSpec("thread",
                        Arrays.asList("_id", "recipient_id"),
                        legacyRichTypes("_id", "INTEGER", "recipient_id", "INTEGER")),
                new StrictLegacySqlProjection.RichSchemaSpec("message",
                        Arrays.asList("_id", "date_sent", "date_received", "type",
                                "thread_id", "body", "from_recipient_id",
                                "to_recipient_id"),
                        legacyRichTypes(
                                "_id", "INTEGER", "date_sent", "INTEGER",
                                "date_received", "INTEGER", "type", "INTEGER",
                                "thread_id", "INTEGER", "body", "TEXT",
                                "from_recipient_id", "INTEGER",
                                "to_recipient_id", "INTEGER")),
                new StrictLegacySqlProjection.RichSchemaSpec("attachment",
                        Arrays.asList("_id", "message_id", "content_type",
                                "data_size", "file_name"),
                        legacyRichTypes(
                                "_id", "INTEGER", "message_id", "INTEGER",
                                "content_type", "TEXT", "data_size", "INTEGER",
                                "file_name", "TEXT")),
                new StrictLegacySqlProjection.RichSchemaSpec("groups",
                        Arrays.asList("recipient_id", "title"),
                        legacyRichTypes("recipient_id", "INTEGER", "title", "TEXT")));

        Map<Long, RawRecipient> recipients = new LinkedHashMap<>();
        Map<Long, Long> threadRecipient = new LinkedHashMap<>();
        Map<Long, RawMessage> messages = new LinkedHashMap<>();
        Map<Long, RawAttachment> attachments = new LinkedHashMap<>();
        long[] mediaBytes = {0};
        Map<Long, String> groupTitles = new LinkedHashMap<>();

        byte[] pool = null;
        boolean poolSeen = false;
        boolean poolAmbiguous = false;
        try (SignalBackupInput backup = new SignalBackupInput(digesting, passphrase)) {
            if (backup.getFormatVersion() == 1) projection.allowLegacy298();
            for (long frameIndex = 0; frameIndex < MAX_FRAMES; frameIndex++) {
                if (Thread.currentThread().isInterrupted()) throw new IOException("Cancelled");
                BackupFrame frame = backup.readFrame(capturePool);
                switch (frame.kind) {
                    case END:
                        if (digesting.read() != -1) {
                            throw new BackupException("Unexpected data after end marker");
                        }
                        Snapshot snapshot = assemble(digest, mediaBytes, recipients, threadRecipient,
                                messages, attachments, projection.databaseVersion(), groupTitles);
                        LegacyOwnerBinding owner = projection.databaseVersion() == 298 || poolAmbiguous || pool == null
                                ? null : LegacyOwnerBinding.from(snapshot, pool);
                        if (owner != null) owner.retainProfileKey(recipients.get(owner.selfRecipientId()).profileKey);
                        return new VerifiedSnapshot(snapshot, owner);
                    case KEY_VALUE:
                        if (frame.accountPoolFrame) {
                            if (poolSeen) {
                                poolAmbiguous = true;
                                if (frame.accountPool != null) Arrays.fill(frame.accountPool, (byte) 0);
                            } else {
                                poolSeen = true;
                                pool = frame.accountPool;
                            }
                        }
                        break;
                    case HEADER:
                        throw new BackupException("Unexpected second backup header");
                    case VERSION:
                        projection.accept(frame);
                        break;
                    case STATEMENT: {
                        StrictLegacySqlProjection.TypedRow row;
                        try {
                            row = projection.accept(frame);
                        } catch (BackupException.UnsupportedProfile unsupported) {
                            if (projection.databaseVersion() == 298) {
                                throw new BackupException("Unsupported Signal v298 table layout", unsupported);
                            }
                            throw unsupported;
                        }
                        if (row != null) projectRow(row, recipients, threadRecipient,
                                messages, attachments, projection.databaseVersion() == 298, groupTitles);
                        break;
                    }
                    case ATTACHMENT:
                        projectAttachment(backup, frame, attachments, mediaBytes,
                                projection.databaseVersion() == 298);
                        break;
                    case STICKER:
                    case AVATAR:
                        if (!projection.richSchemaSelected()) {
                            throw new BackupException("Unsupported binary frame: " + frame.kind);
                        }
                        if (frame.binary == null) throw new BackupException("Missing binary record");
                        backup.readBinaryTo(DISCARD_BINARY, frame.binary.length);
                        break;
                    default:
                        if (frame.binary != null) {
                            throw new BackupException("Unsupported binary frame: " + frame.kind);
                        }
                        break;
                }
            }
            throw new BackupException("Backup frame limit exceeded");
        } finally {
            if (pool != null) Arrays.fill(pool, (byte) 0);
        }
    }

    private static Map<String,String> legacyRichTypes(String... entries) {
        if((entries.length&1)!=0)throw new IllegalArgumentException("type pair");
        Map<String,String> result=new LinkedHashMap<>();
        for(int i=0;i<entries.length;i+=2)result.put(entries[i],entries[i+1]);
        return result;
    }

    private static final java.io.OutputStream DISCARD_BINARY = new java.io.OutputStream() {
        @Override public void write(int value) {}
        @Override public void write(byte[] bytes, int offset, int size) {}
    };

    private static void projectRow(StrictLegacySqlProjection.TypedRow row,
            Map<Long, RawRecipient> recipients,
            Map<Long, Long> threadRecipient,
            Map<Long, RawMessage> messages,
            Map<Long, RawAttachment> attachments, boolean legacy298,
            Map<Long, String> groupTitles) throws IOException {
        String table = row.table();
        switch (table) {
            case "recipient": {
                boolean withKey = matchesColumns(row, "_id", "e164", "aci",
                        "system_given_name", "system_family_name",
                        "profile_given_name", "profile_family_name", "profile_key");
                boolean profile = withKey || matchesColumns(row, "_id", "e164", "aci",
                        "system_given_name", "system_family_name",
                        "profile_given_name", "profile_family_name");
                if (!profile && !matchesColumns(row, "_id", "e164", "aci")) {
                    throw new BackupException("unexpected column order for recipient");
                }
                long id = requireLong(row, 0, "_id");
                String e164 = optionalString(row, 1);
                String aci = optionalString(row, 2);
                String systemGivenName = profile ? optionalName(row, 3, "system_given_name") : null;
                String systemFamilyName = profile ? optionalName(row, 4, "system_family_name") : null;
                String profileGivenName = profile ? optionalName(row, 5, "profile_given_name") : null;
                String profileFamilyName = profile ? optionalName(row, 6, "profile_family_name") : null;
                if (aci != null && !CANONICAL_UUID.matcher(aci).matches()) {
                    throw new BackupException("recipient aci not canonical");
                }
                if (recipients.containsKey(id)) {
                    throw new BackupException("duplicate recipient _id");
                }
                if (recipients.size() >= MAX_RECIPIENTS) {
                    throw new BackupException("recipient count exceeded");
                }
                RawRecipient recipient = new RawRecipient(id, e164, aci,
                        systemGivenName, systemFamilyName,
                        profileGivenName, profileFamilyName);
                if (withKey) recipient.profileKey = optionalString(row, 7);
                recipients.put(id, recipient);
                break;
            }
            case "thread": {
                expectColumns(row, "_id", "recipient_id");
                long id = requireLong(row, 0, "_id");
                long recipientId = requireLong(row, 1, "recipient_id");
                if (threadRecipient.containsKey(id)) {
                    throw new BackupException("duplicate thread _id");
                }
                if (threadRecipient.size() >= MAX_THREADS) {
                    throw new BackupException("thread count exceeded");
                }
                threadRecipient.put(id, recipientId);
                break;
            }
            case "message": {
                expectColumns(row, "_id", "date_sent", "date_received", "type", "thread_id",
                        "body", "from_recipient_id", "to_recipient_id");
                long id = requireLong(row, 0, "_id");
                long sent = requireLong(row, 1, "date_sent");
                long received = requireLong(row, 2, "date_received");
                long type = requireLong(row, 3, "type");
                long threadId = requireLong(row, 4, "thread_id");
                String body = optionalString(row, 5);
                Long from = optionalLong(row, 6);
                Long to = optionalLong(row, 7);
                if (messages.containsKey(id)) {
                    throw new BackupException("duplicate message _id");
                }
                if (messages.size() >= MAX_MESSAGES) {
                    throw new BackupException("message count exceeded");
                }
                messages.put(id, new RawMessage(id, threadId, sent, received, type,
                        body, from, to));
                break;
            }
            case "groups": {
                expectColumns(row, "recipient_id", "title");
                long recipientId = requireLong(row, 0, "recipient_id");
                if (groupTitles.containsKey(recipientId) || groupTitles.size() >= MAX_RECIPIENTS) {
                    throw new BackupException("Group recipient limit or duplicate");
                }
                String title = optionalName(row, 1, "title");
                groupTitles.put(recipientId, title == null ? "" : title);
                break;
            }
            case "attachment": {
                expectColumns(row, "_id", "message_id", "content_type", "data_size", "file_name");
                long id = requireLong(row, 0, "_id");
                long messageId = requireLong(row, 1, "message_id");
                String contentType = optionalString(row, 2);
                Long size = legacy298 ? optionalLong(row, 3) : Long.valueOf(requireLong(row, 3, "data_size"));
                long dataSize = size == null ? -1L : size;
                String fileName = optionalString(row, 4);
                if (attachments.containsKey(id)) {
                    throw new BackupException("duplicate attachment _id");
                }
                if (attachments.size() >= MAX_ATTACHMENTS) {
                    throw new BackupException("attachment count exceeded");
                }
                attachments.put(id, new RawAttachment(id, messageId, dataSize,
                        contentType, fileName));
                break;
            }
            default:
                throw new BackupException("unknown projected table: " + table);
        }
    }

    private static void projectAttachment(SignalBackupInput backup, BackupFrame frame,
            Map<Long, RawAttachment> attachments, long[] mediaBytes, boolean legacy298) throws IOException {
        BackupFrame.BinaryRecord binary = frame.binary;
        if (binary == null) throw new BackupException("attachment frame missing binary record");
        long rowId = binary.rowId;
        long length = binary.length;
        if (length < 0 || (!legacy298 && length > MAX_ATTACHMENT_BYTES)) {
            throw new StreamRequired("Attachment requires streaming");
        }
        RawAttachment raw = attachments.get(rowId);
        if (raw == null) throw new BackupException("binary for unknown attachment _id");
        if (raw.binarySeen) throw new BackupException("duplicate binary for attachment _id");
        if (raw.dataSize != length) throw new BackupException("attachment length mismatch");

        // Monotonic budget: reject before allocating or consuming this binary.
        raw.binarySeen = true;
        if (legacy298 && (length == 0 || length > MAX_ATTACHMENT_BYTES
                || length > MAX_TOTAL_ATTACHMENT_BYTES - mediaBytes[0] || raw.contentType == null)) {
            backup.readBinaryTo(DISCARD_BINARY, length);
            return;
        }
        long nextTotal = Math.addExact(mediaBytes[0], length);
        if (nextTotal > MAX_TOTAL_ATTACHMENT_BYTES) {
            throw new StreamRequired("Attachment total requires streaming");
        }

        ByteArrayOutputStream sink = new ByteArrayOutputStream((int) length);
        backup.readBinaryTo(sink, length);
        byte[] bytes = sink.toByteArray();
        if (bytes.length != length) {
            throw new BackupException("short attachment binary");
        }
        raw.bytes = bytes;
        mediaBytes[0] = nextTotal;
    }

    private static Snapshot assemble(MessageDigest digest, long[] mediaBytes,
            Map<Long, RawRecipient> recipients,
            Map<Long, Long> threadRecipient,
            Map<Long, RawMessage> messages,
            Map<Long, RawAttachment> attachments, int databaseVersion,
            Map<Long, String> groupTitles) throws IOException {
        for (Map.Entry<Long, Long> entry : threadRecipient.entrySet()) {
            if (!recipients.containsKey(entry.getValue())) {
                throw new BackupException("dangling thread.recipient_id");
            }
        }

        List<Message> outMessages = new ArrayList<>(messages.size());
        for (RawMessage raw : messages.values()) {
            if (!threadRecipient.containsKey(raw.threadId)) {
                throw new BackupException("dangling message.thread_id");
            }
            if (raw.fromRecipientId != null && !recipients.containsKey(raw.fromRecipientId)) {
                throw new BackupException("dangling message.from_recipient_id");
            }
            if (raw.toRecipientId != null && !recipients.containsKey(raw.toRecipientId)) {
                throw new BackupException("dangling message.to_recipient_id");
            }
            String senderAci = raw.fromRecipientId == null
                    ? null : recipients.get(raw.fromRecipientId).aci;
            String recipientAciOut = raw.toRecipientId == null
                    ? null : recipients.get(raw.toRecipientId).aci;
            outMessages.add(new Message(raw.id, raw.threadId, raw.sentMillis,
                    raw.receivedMillis, raw.type, raw.body, senderAci, recipientAciOut,
                    raw.fromRecipientId, raw.toRecipientId));
        }

        List<Attachment> outAttachments = new ArrayList<>(attachments.size());
        long totalBytes = 0;
        for (RawAttachment raw : attachments.values()) {
            if (!messages.containsKey(raw.messageId)) {
                throw new BackupException("dangling attachment.message_id");
            }
            if (raw.bytes == null) {
                if (databaseVersion == 298) continue;
                throw new BackupException("attachment missing binary");
            }
            if (raw.bytes.length != raw.dataSize) {
                throw new BackupException("attachment size mismatch");
            }
            totalBytes = Math.addExact(totalBytes, raw.bytes.length);
            if (totalBytes > MAX_TOTAL_ATTACHMENT_BYTES) {
                throw new BackupException("attachment total exceeds budget");
            }
            outAttachments.add(new Attachment(raw.id, raw.messageId,
                    raw.contentType, raw.fileName, raw.bytes));
        }

        if (totalBytes != mediaBytes[0]) throw new BackupException("Attachment total mismatch");
        List<Recipient> outRecipients = new ArrayList<>(recipients.size());
        for (RawRecipient raw : recipients.values()) {
            outRecipients.add(new Recipient(raw.id, raw.e164, raw.aci,
                    raw.systemGivenName, raw.systemFamilyName,
                    raw.profileGivenName, raw.profileFamilyName));
        }

        List<ThreadIdentity> outThreads = new ArrayList<>(threadRecipient.size());
        for (Map.Entry<Long, Long> entry : threadRecipient.entrySet()) {
            outThreads.add(new ThreadIdentity(entry.getKey(), entry.getValue()));
        }

        return new Snapshot(hex(digest.digest()), outMessages, outAttachments,
                outRecipients, outThreads, databaseVersion, groupTitles,
                attachments.size() - outAttachments.size());
    }

    private static boolean matchesColumns(StrictLegacySqlProjection.TypedRow row,
            String... names) {
        List<String> cols = row.columnNames();
        if (cols.size() != names.length || row.size() != names.length) return false;
        for (int i = 0; i < names.length; i++) {
            if (!names[i].equalsIgnoreCase(cols.get(i))) return false;
        }
        return true;
    }

    private static void expectColumns(StrictLegacySqlProjection.TypedRow row, String... names)
            throws IOException {
        if (!matchesColumns(row, names)) {
            throw new BackupException("unexpected column order for " + row.table());
        }
    }

    private static String optionalName(StrictLegacySqlProjection.TypedRow row, int index,
            String column) throws IOException {
        final String value;
        try {
            value = optionalString(row, index);
        } catch (BackupException malformed) {
            return null;
        }
        return sanitizeOptionalName(value);
    }

    private static String sanitizeOptionalName(String value) {
        if (value == null || value.length() > MAX_RECIPIENT_NAME_CHARS) return null;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (Character.isISOControl(c) || Character.getType(c) == Character.FORMAT) {
                return null;
            }
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private static long requireLong(StrictLegacySqlProjection.TypedRow row, int index,
            String column) throws IOException {
        BackupFrame.SqlParameter param = row.parameter(index);
        if (param == null || param.type != BackupFrame.SqlParameter.Type.INTEGER
                || !(param.value instanceof Long)) {
            throw new BackupException("expected integer at " + column);
        }
        return (Long) param.value;
    }

    private static Long optionalLong(StrictLegacySqlProjection.TypedRow row, int index)
            throws IOException {
        BackupFrame.SqlParameter param = row.parameter(index);
        if (param == null || param.type == BackupFrame.SqlParameter.Type.NULL) return null;
        if (param.type != BackupFrame.SqlParameter.Type.INTEGER
                || !(param.value instanceof Long)) {
            throw new BackupException("expected nullable integer");
        }
        return (Long) param.value;
    }

    private static String optionalString(StrictLegacySqlProjection.TypedRow row, int index)
            throws IOException {
        BackupFrame.SqlParameter param = row.parameter(index);
        if (param == null || param.type == BackupFrame.SqlParameter.Type.NULL) return null;
        if (param.type != BackupFrame.SqlParameter.Type.STRING
                || !(param.value instanceof String)) {
            throw new BackupException("expected nullable text");
        }
        return (String) param.value;
    }

    private static String hex(byte[] bytes) {
        final char[] digits = "0123456789abcdef".toCharArray();
        char[] out = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            out[i * 2] = digits[v >>> 4];
            out[i * 2 + 1] = digits[v & 0xF];
        }
        return new String(out);
    }

    private static final class NonClosingInputStream extends FilterInputStream {
        NonClosingInputStream(InputStream in) { super(in); }
        @Override public void close() { /* caller owns source */ }
    }

    private static final class RawRecipient {
        final long id;
        final String e164, aci;
        final String systemGivenName, systemFamilyName, profileGivenName, profileFamilyName;
        String profileKey;
        RawRecipient(long id, String e164, String aci) {
            this(id, e164, aci, null, null, null, null);
        }
        RawRecipient(long id, String e164, String aci, String systemGivenName,
                String systemFamilyName, String profileGivenName, String profileFamilyName) {
            this.id = id;
            this.e164 = e164;
            this.aci = aci;
            this.systemGivenName = systemGivenName;
            this.systemFamilyName = systemFamilyName;
            this.profileGivenName = profileGivenName;
            this.profileFamilyName = profileFamilyName;
        }
    }

    private static final class RawMessage {
        final long id, threadId, sentMillis, receivedMillis, type;
        final String body;
        final Long fromRecipientId, toRecipientId;
        RawMessage(long id, long threadId, long sentMillis, long receivedMillis,
                long type, String body, Long fromRecipientId, Long toRecipientId) {
            this.id = id;
            this.threadId = threadId;
            this.sentMillis = sentMillis;
            this.receivedMillis = receivedMillis;
            this.type = type;
            this.body = body;
            this.fromRecipientId = fromRecipientId;
            this.toRecipientId = toRecipientId;
        }
    }

    private static final class RawAttachment {
        boolean binarySeen;
        final long id, messageId, dataSize;
        final String contentType, fileName;
        byte[] bytes;
        RawAttachment(long id, long messageId, long dataSize,
                String contentType, String fileName) {
            this.id = id;
            this.messageId = messageId;
            this.dataSize = dataSize;
            this.contentType = contentType;
            this.fileName = fileName;
        }
    }

    public record Recipient(long id, String e164, String aci,
            String systemGivenName, String systemFamilyName,
            String profileGivenName, String profileFamilyName) {
        public Recipient(long id, String e164, String aci) {
            this(id, e164, aci, null, null, null, null);
        }
        public String displayName() {
            String system = sanitizeOptionalName(joinName(systemGivenName, systemFamilyName));
            if (system != null) {
                return system;
            }
            return sanitizeOptionalName(joinName(profileGivenName, profileFamilyName));
        }
        private static String joinName(String given, String family) {
            String g = cleanName(given);
            String f = cleanName(family);
            if (g == null) return f;
            if (f == null) return g;
            return g + " " + f;
        }
        private static String cleanName(String value) {
            return sanitizeOptionalName(value);
        }
    }

    public record ThreadIdentity(long id, long recipientId) { }

    public record Message(long id, long threadId, long sentMillis, long receivedMillis,
                          long type, String body, String senderAci, String recipientAci,
                          Long senderRecipientId, Long destinationRecipientId) { }

    public record Attachment(long id, long messageId, String contentType,
                             String name, byte[] bytes) {
        public Attachment {
            if (bytes == null) throw new IllegalArgumentException("bytes");
            bytes = bytes.clone();
        }
        @Override public byte[] bytes() { return bytes.clone(); }
        @Override public boolean equals(Object other) {
            if (this == other) return true;
            if (!(other instanceof Attachment that)) return false;
            return id == that.id
                    && messageId == that.messageId
                    && Objects.equals(contentType, that.contentType)
                    && Objects.equals(name, that.name)
                    && Arrays.equals(bytes, that.bytes);
        }
        @Override public int hashCode() {
            int h = Long.hashCode(id);
            h = 31 * h + Long.hashCode(messageId);
            h = 31 * h + Objects.hashCode(contentType);
            h = 31 * h + Objects.hashCode(name);
            h = 31 * h + Arrays.hashCode(bytes);
            return h;
        }
    }

    public record VerifiedSnapshot(Snapshot snapshot, LegacyOwnerBinding owner) { }

    public record Snapshot(String sourceSha256,
                           List<Message> messages,
                           List<Attachment> attachments,
                           List<Recipient> recipients,
                           List<ThreadIdentity> threads,
                           int databaseVersion,
                           Map<Long, String> groupTitles,
                           int omittedAttachments) {
        public Snapshot(String sourceSha256, List<Message> messages, List<Attachment> attachments,
                        List<Recipient> recipients, List<ThreadIdentity> threads) {
            this(sourceSha256, messages, attachments, recipients, threads, EXPECTED_DATABASE_VERSION, Map.of(), 0);
        }

        public Snapshot {
            groupTitles = Map.copyOf(groupTitles);
            if (sourceSha256 == null) throw new IllegalArgumentException("sourceSha256");
            if (messages == null) throw new IllegalArgumentException("messages");
            if (attachments == null) throw new IllegalArgumentException("attachments");
            if (recipients == null) throw new IllegalArgumentException("recipients");
            if (threads == null) throw new IllegalArgumentException("threads");
            List<Message> messageCopy = new ArrayList<>(messages.size());
            for (Message message : messages) {
                messageCopy.add(Objects.requireNonNull(message, "messages element"));
            }
            messages = Collections.unmodifiableList(messageCopy);
            List<Attachment> attachmentCopy = new ArrayList<>(attachments.size());
            for (Attachment attachment : attachments) {
                attachmentCopy.add(Objects.requireNonNull(attachment, "attachments element"));
            }
            attachments = Collections.unmodifiableList(attachmentCopy);
            List<Recipient> recipientCopy = new ArrayList<>(recipients.size());
            for (Recipient recipient : recipients) {
                recipientCopy.add(Objects.requireNonNull(recipient, "recipients element"));
            }
            recipients = Collections.unmodifiableList(recipientCopy);
            List<ThreadIdentity> threadCopy = new ArrayList<>(threads.size());
            for (ThreadIdentity thread : threads) {
                threadCopy.add(Objects.requireNonNull(thread, "threads element"));
            }
            threads = Collections.unmodifiableList(threadCopy);
        }
    }
}
