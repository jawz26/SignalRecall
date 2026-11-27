package com.example.signalarchivereader.backup;

import java.io.*;
import java.security.*;
import java.util.*;
import java.util.function.BooleanSupplier;
import java.util.regex.Pattern;
import com.example.signalarchivereader.backup.LegacyExportDiagnostic.Feature;

/** Reads the authenticated backup as typed records. No source SQL is executed. */
public final class LegacyLayoutReader {
    private static final Set<String> TRACKED =
            Set.of("recipient", "recipient_preferences", "groups", "thread", "sms", "mms", "message",
                    "part", "attachment", "call");
    private static final Set<String> UNMAPPED_HISTORY =
            Set.of("reaction", "mention", "group_receipts", "poll", "poll_vote");
    private static final Pattern CREATE = Pattern.compile(
            "^CREATE\\s+TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?", Pattern.CASE_INSENSITIVE);
    private static final Pattern INSERT = Pattern.compile("^INSERT\\s+INTO\\s+", Pattern.CASE_INSENSITIVE);
    private static final Pattern VALUES = Pattern.compile(
            "^VALUES\\s*\\(\\s*(?:\\?\\s*(?:,\\s*\\?\\s*)*)?\\)\\s*;?$", Pattern.CASE_INSENSITIVE);
    private static final Pattern E164 = Pattern.compile("\\+?[1-9][0-9]{1,14}");
    private static final long SECURE_PUSH = 0x800000L | 0x200000L;
    private static final long MAX_MEDIA = 64L << 30;
    private static final int MAX_CATALOG_ROWS = 250_000;
    private static final int MAX_SNAPSHOT_ROWS = 100_000;
    public static final int MAX_PAGED_MESSAGES = 1_000_000;
    private static final int MAX_PAGED_ROWS = MAX_PAGED_MESSAGES + MAX_CATALOG_ROWS;
    private static final OutputStream DISCARD = new OutputStream() {
        @Override public void write(int b) {}
        @Override public void write(byte[] b, int off, int n) {}
    };

    private LegacyLayoutReader() {}

    public interface Sink {
        OutputStream open(long row, long frameId, long size) throws IOException;
    }
    public interface MessageSink {
        void accept(Message message) throws IOException;
        boolean contains(String key) throws IOException;
    }
    public record Message(String key, long thread, long sent, long received, long type,
                          Long sender, String body, String sourceLocalSender) {
        public Message(String key, long thread, long sent, long received, long type, Long sender, String body) {
            this(key, thread, sent, received, type, sender, body, null);
        }
    }
    public record Media(long row, long frameId, String parent, long size, String mime, String name) {}
    public record MediaSlot(String parent, boolean available, String mime, String name,
                            boolean quoted, String quoteTargetMime) {}
    public record Call(String key, long time, String peer, String type, String direction, String state) {}
    public record ExportGroup(byte[] masterKey, LegacyGroupEvidence snapshot, boolean member) {}
    public record ExportChat(long id, long peer, String title, ExportGroup group) {}
    public record ContactRegistration(boolean registered, long unregisteredAt) {
        public static final ContactRegistration UNKNOWN = new ContactRegistration(false, 0);
    }
    public record ExportContact(UUID aci, String name, ContactRegistration registration, Long e164) {
        public ExportContact(UUID aci, String name, ContactRegistration registration) {
            this(aci, name, registration, null);
        }
    }
    public enum ExportGap { NONE, MESSAGE_TYPE, MESSAGE_DETAILS, QUOTE, GROUP, IDENTITY, CALL, CAPTURE_LIMIT }
    private static final long EXPIRATION_TIMER_CHANGE_BIT = 0x40000;

    public static boolean isTimerChangeType(long value, boolean outgoing) {
        return value == (SECURE_PUSH | EXPIRATION_TIMER_CHANGE_BIT | (outgoing ? 23 : 20));
    }

    public enum SimpleNotice { IDENTITY_UPDATE, IDENTITY_DEFAULT, IDENTITY_VERIFIED, MESSAGE_REQUEST_ACCEPTED }

    public static SimpleNotice simpleNotice(long type) {
        long base = type & 0x1f;
        if (base != 20 && base != 22 && base != 23) return null;
        long flags = type & ~(SECURE_PUSH | 0x1fL);
        if (flags == 0x600000000L) return SimpleNotice.MESSAGE_REQUEST_ACCEPTED;
        if (flags == 0x200) return SimpleNotice.IDENTITY_UPDATE;
        if (flags == 0x2000) return SimpleNotice.IDENTITY_DEFAULT;
        if (flags == 0x4000) return SimpleNotice.IDENTITY_VERIFIED;
        return null;
    }

    public record ExportQuote(long sent, long author, String body, boolean missing) {}
    public enum ExportTextStyle { BOLD, ITALIC, SPOILER, STRIKETHROUGH, MONOSPACE }
    public record ExportTextRange(int start, int length, ExportTextStyle style, UUID mention) {
        public boolean fits(String body) {
            return (style == null) != (mention == null) && LegacyBodyRanges.validSpan(body, start, length);
        }
    }

    public record ExportTimer(long durationMs, Long startMs, boolean read) {}

    public record ExportMessage(Message value, long author, boolean outgoing, boolean remoteDeleted,
                                ExportQuote quote, Long timerChangeMs, boolean viewOnce,
                                List<ExportTextRange> ranges, ExportTimer timer) {
        public ExportMessage(Message value, long author, boolean outgoing, boolean remoteDeleted,
                             ExportQuote quote, Long timerChangeMs, boolean viewOnce, List<ExportTextRange> ranges) {
            this(value, author, outgoing, remoteDeleted, quote, timerChangeMs, viewOnce, ranges, null);
        }
        public ExportMessage(Message value, long author, boolean outgoing, boolean remoteDeleted,
                             ExportQuote quote, Long timerChangeMs, boolean viewOnce) {
            this(value, author, outgoing, remoteDeleted, quote, timerChangeMs, viewOnce, List.of());
        }
        public ExportMessage(Message value, long author, boolean outgoing, boolean remoteDeleted,
                             ExportQuote quote, Long timerChangeMs) {
            this(value, author, outgoing, remoteDeleted, quote, timerChangeMs, false);
        }
    }
    public record ExportGroupCall(long author, Long ringer, Long starter, Long ended) {}
    public record ExportCall(long id, long peer, long time, long sent, long received,
                             long type, long direction, long state, boolean read, ExportGroupCall group) {
        public ExportCall(long id, long peer, long time, long sent, long received,
                          long type, long direction, long state, boolean read) {
            this(id, peer, time, sent, received, type, direction, state, read, null);
        }
    }
    public record ExportReceipt(String message, long recipient, int status, long timestamp, boolean sealedSender) {}
    public record ExportReaction(String message, long author, String emoji, long sent, long received) {}
    public record ExportCallLink(ExportCall call, long thread) {}
    public record ExportRevision(String original, String latest) {}
    public enum ExportOmission {
        REACTIONS("Reaction rows"), MENTIONS("Mention rows"), GROUP_RECEIPTS("Group receipt rows"),
        POLLS("Poll rows"), POLL_VOTES("Poll vote rows"), DIRECTION("Messages missing direction or time"),
        TYPE("Messages with unsupported type"), DETAILS("Messages with unsupported details"),
        QUOTE("Messages with unsupported replies"), QUOTED_MEDIA("Messages with quoted media"),
        CALLS("Call records"), EDITS("Message edit rows"), IDENTITY("Messages with unresolved participants"),
        GROUP("Messages with unresolved group details"), DUPLICATE("Messages with duplicate sender and sent time");

        public final String label;
        ExportOmission(String label) { this.label = label; }
    }

    public enum MessageDetailIssue {
        TIMER("Disappearing-message timer", "expires_in", "expire_started"),
        TIMER_EXPIRY_POLICY("Timed messages excluded by Signal expiry policy"),
        VIEW_ONCE("View-once media", "view_once"),
        STORY("Story metadata", "story_type", "parent_story_id"),
        SHARED_CONTACT("Shared contacts", "shared_contacts"),
        LINK_PREVIEW("Link preview", "link_previews"),
        TEXT_RANGES("Message formatting ranges", "message_ranges"),
        EXTRAS("Extra message fields", "message_extras"),
        EMPTY("No message body or ordinary media");

        public final String label;
        private final String[] fields;

        MessageDetailIssue(String label, String... fields) {
            this.label = label;
            this.fields = fields;
        }
    }

    private static final MessageDetailIssue[] MESSAGE_DETAIL_ISSUES = MessageDetailIssue.values();

    public enum QuoteExportIssue {
        MALFORMED_FIELDS("Invalid or unreadable quote fields"),
        MISSING_AUTHOR("Quote author reference missing"),
        UNSUPPORTED_TYPE("Unsupported quote type"),
        UNSUPPORTED_FORMATTING("Unsupported quote formatting"),
        UNVERIFIED_AUTHOR("Quote author could not be verified"),
        EMPTY_QUOTE("Quote has no text or quoted media"),
        PARENT_HAS_NO_CONTENT("Quoted-media message has no body or ordinary media"),
        NO_EXPORTABLE_QUOTE("Quoted media has no exportable quote");

        public final String label;
        QuoteExportIssue(String label) { this.label = label; }
    }

    private static final class QuoteExportRefusal extends BackupException {
        final QuoteExportIssue issue;

        QuoteExportRefusal(QuoteExportIssue issue) {
            super("Unsupported legacy quote");
            this.issue = issue;
        }
    }

    public record ExportRow(Message message, long from, long to, boolean outgoing,
                            boolean remoteDeleted, ExportQuote quote, Long timerChangeMs, boolean viewOnce,
                            List<ExportTextRange> ranges, ExportTimer timer) {
        public ExportRow(Message message, long from, long to, boolean outgoing,
                         boolean remoteDeleted, ExportQuote quote, Long timerChangeMs, boolean viewOnce,
                         List<ExportTextRange> ranges) {
            this(message, from, to, outgoing, remoteDeleted, quote, timerChangeMs, viewOnce, ranges, null);
        }
        public ExportRow(Message message, long from, long to, boolean outgoing,
                         boolean remoteDeleted, ExportQuote quote, Long timerChangeMs, boolean viewOnce) {
            this(message, from, to, outgoing, remoteDeleted, quote, timerChangeMs, viewOnce, List.of());
        }
        public ExportRow(Message message, long from, long to, boolean outgoing,
                         boolean remoteDeleted, ExportQuote quote, Long timerChangeMs) {
            this(message, from, to, outgoing, remoteDeleted, quote, timerChangeMs, false);
        }
    }
    public record ExportCatalog(Map<Long, String> threads, Map<Long, UUID> acis,
                                Map<Long, String> contacts, Map<Long, ContactRegistration> registrations, Map<Long, String> groups,
                                Map<String, ExportGroup> exportGroups, Set<String> quotedMedia,
                                byte[] accountPool, UUID publicOwner, boolean publicOwnerConflict,
                                List<ExportReceipt> receipts, List<ExportReaction> reactions,
                                List<ExportCallLink> calls, Map<String, ExportRevision> revisions,
                                Map<Long, Long> phoneContacts, Set<Long> recipientIds,
                                Map<Long, Long> observedPhones) {
        public boolean hasContact(long id) {
            return !groups.containsKey(id) && (acis.containsKey(id) || phoneContacts.containsKey(id));
        }
        public byte[] bind(UUID self) throws GeneralSecurityException {
            return accountPool == null ? null : LegacyOwnerBinding.deriveBackupId(self, accountPool);
        }
    }

    public enum CallExportIssue {
        INVALID_ROW("Invalid call row"),
        MISSING_LINK("Call has no linked message"),
        UNMATCHED_MESSAGE("Linked message row is unavailable"),
        UNLINKED_MESSAGE("Call message has no corresponding call row"),
        PEER_MISMATCH("Call peer differs from the conversation"),
        TIME_OR_READ("Call has no verified time or read state"),
        GROUP_LINK("Group call has an ambiguous message link"),
        GROUP_DETAILS("Group call details could not be represented"),
        INDIVIDUAL_STATE("Unsupported individual call direction or state"),
        UNSUPPORTED_VARIANT("Unsupported call type or message type"),
        UNVERIFIED_PEER("Export peer could not be verified"),
        DUPLICATE("Duplicate call or message link");

        public final String label;
        CallExportIssue(String label) { this.label = label; }
    }

    public interface ExportSink {
        void add(ExportRow row) throws IOException;
        void omit(ExportOmission reason);
        default void omitCall(CallExportIssue reason) { omit(ExportOmission.CALLS); }
        void catalog(ExportCatalog catalog);
        default void quoteIssue(QuoteExportIssue issue) {}
        default void messageTypeIssue(long type) {}
        default void messageDetailIssue(MessageDetailIssue issue) {}
    }


    public record ExportHistory(UUID self, List<ExportChat> chats, List<ExportMessage> messages,
                                List<ExportCall> calls, Map<Long, ExportContact> contacts, byte[] boundBackupId) {
        public ExportHistory {
            boundBackupId = boundBackupId == null ? null : boundBackupId.clone();
        }
        @Override public byte[] boundBackupId() {
            return boundBackupId == null ? null : boundBackupId.clone();
        }
    }

    public record Source(String digest, List<Message> messages, int messageCount, List<Media> media,
                         Map<Long, String> threadNames, Map<Long, String> recipientNames, int missingMedia,
                         List<Call> calls, ExportHistory exportHistory, List<MediaSlot> mediaSlots, ExportGap exportGap) {
        public Source(String digest, List<Message> messages, int messageCount, List<Media> media,
                      Map<Long, String> threadNames, Map<Long, String> recipientNames, int missingMedia) {
            this(digest, messages, messageCount, media, threadNames, recipientNames, missingMedia, List.of());
        }
        public Source(String digest, List<Message> messages, int messageCount, List<Media> media,
                      Map<Long, String> threadNames, Map<Long, String> recipientNames, int missingMedia,
                      List<Call> calls) {
            this(digest, messages, messageCount, media, threadNames, recipientNames, missingMedia, calls,
                    null, List.of(), ExportGap.NONE);
        }
    }

    private record FrameKey(long row, long unique) {}
    private record CallRow(long id, long callId, long peer, Long time, long type, Long direction, Long state, Long read,
                           Long messageId, Long ringer) {}
    private record GroupCallMessage(Long author, Long read) {}
    private record LinkedCallMessage(Long sent, Long read) {}
    private record DirectionEvidence(Message message, long from, long to, boolean outgoing, boolean remoteDeleted,
                                     ExportQuote quote) {}
    private record Declaration(long row, Long unique, long parent, long size, Long order,
                               String mime, String name, FileEvidence file, boolean quoted, String quoteTargetMime) {}

    private enum FileEvidence { UNKNOWN, UNAVAILABLE, LOCAL_PATH }

    private static class Borrowed extends FilterInputStream {
        Borrowed(InputStream input) { super(input); }
        @Override public void close() {}
    }

    /** Database 332 is tried with the existing account-aware reader before any schema fallback. */
    public static boolean preferAccountAwareReader(BufferedInputStream input, String key) throws IOException {
        final int limit = 256 * 1024;
        input.mark(limit + 1);
        var prefix = new Borrowed(input) {
            private int left = limit;
            @Override public int read(byte[] b, int off, int n) throws IOException {
                if (left == 0) return -1;
                int read = super.read(b, off, Math.min(n, left));
                if (read > 0) left -= read;
                return read;
            }
        };
        try (var backup = new SignalBackupInput(prefix, key)) {
            var frame = backup.readFrame();
            return frame.kind == BackupFrame.Kind.VERSION && frame.databaseVersion == 332;
        } catch (EOFException endOfPrefix) {
            return false;
        } finally { input.reset(); }
    }

    public static Source read(InputStream input, String key, Sink sink, BooleanSupplier cancelled)
            throws IOException {
        return read(input, key, sink, null, cancelled);
    }

    public static Source read(InputStream input, String key, Sink sink, MessageSink messageSink,
            BooleanSupplier cancelled) throws IOException {
        return read(input, key, sink, messageSink, cancelled, null, null);
    }

    public static LegacyExportDiagnostic.Scan diagnose(InputStream input, String key, BooleanSupplier cancelled)
            throws IOException {
        var keys = new HashSet<String>();
        var index = new MessageSink() {
            @Override public void accept(Message row) throws IOException {
                require(keys.add(row.key()), "Duplicate source message");
            }
            @Override public boolean contains(String key) { return keys.contains(key); }
        };
        var counts = new LegacyExportDiagnostic.Counts();
        var source = read(input, key, (row, id, size) -> DISCARD, index, cancelled, counts, null);
        return counts.scan(source);
    }

    public static Source readForExport(InputStream input, String key, Sink sink, MessageSink messageSink,
            BooleanSupplier cancelled, ExportSink exportSink) throws IOException {
        return read(input, key, sink, messageSink, cancelled, null, Objects.requireNonNull(exportSink));
    }

    private static Source read(InputStream input, String key, Sink sink, MessageSink messageSink,
            BooleanSupplier cancelled, LegacyExportDiagnostic.Counts diagnostics, ExportSink exportSink) throws IOException {
        MessageDigest sha;
        try { sha = MessageDigest.getInstance("SHA-256"); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
        var digest = new DigestInputStream(new Borrowed(input), sha);
        var state = new State(messageSink, diagnostics, exportSink);
        boolean version = false;
        boolean poolSeen = false;
        boolean ambiguousPool = false;
        byte[] pool = null;
        try (var backup = new SignalBackupInput(digest, key)) {
            if (diagnostics != null) diagnostics.containerVersion = backup.getFormatVersion();
            for (long i = 0; i < LegacyAuthenticatedProjection.MAX_FRAMES; i++) {
                require(!cancelled.getAsBoolean(), "Import cancelled");
                var frame = backup.readFrame(true);
                switch (frame.kind) {
                    case VERSION -> {
                        require(!version && frame.databaseVersion > 0, "Invalid database version frame");
                        version = true;
                        state.databaseVersion = frame.databaseVersion;
                        if (diagnostics != null) diagnostics.databaseVersion = frame.databaseVersion;
                    }
                    case STATEMENT -> state.statement(frame.statement);
                    case KEY_VALUE -> {
                        if (state.ownerEvidence != null) state.ownerEvidence.setPublicKey(frame.accountPublicKeyFingerprint);
                        if (frame.accountPoolFrame) {
                            if (poolSeen) {
                                ambiguousPool = true;
                                if (frame.accountPool != null) Arrays.fill(frame.accountPool, (byte) 0);
                            } else {
                                poolSeen = true;
                                pool = frame.accountPool;
                            }
                        }
                    }
                    case ATTACHMENT -> {
                        var b = frame.binary;
                        state.charge(b.length);
                        require(b.rowId > 0 && b.length <= (2L << 30), "Invalid media bounds");
                        put(state.frames, new FrameKey(b.rowId, b.attachmentId), b.length);
                        require(state.frames.size() <= MAX_CATALOG_ROWS, "Too many binary frames");
                        if (b.length == 0) backup.readBinaryTo(DISCARD, 0);
                        else try (var out = sink.open(b.rowId, b.attachmentId, b.length)) {
                            backup.readBinaryTo(out, b.length);
                        }
                    }
                    case AVATAR, STICKER -> {
                        state.charge(frame.binary.length);
                        backup.readBinaryTo(DISCARD, frame.binary.length);
                    }
                    case HEADER -> throw new BackupException("Repeated backup header");
                    case END -> {
                        require(digest.read() == -1, "Trailing bytes after backup end");
                        require(version, "Backup omits its database version");
                        return state.finish(hex(sha.digest()), ambiguousPool ? null : pool);
                    }
                    default -> {}
                }
            }
        } finally {
            if (pool != null) Arrays.fill(pool, (byte) 0);
        }
        throw new BackupException("Backup frame budget exceeded");
    }

    private static final class State {
        final Map<String,List<String>> columns = new HashMap<>();
        final Map<Long,String> recipients = new LinkedHashMap<>();
        final Map<Long,UUID> acis = new HashMap<>();
        final Map<Long,Long> recipientPhones = new HashMap<>();
        final Set<Long> claimedPhones = new HashSet<>();
        final Set<Long> ambiguousPhones = new HashSet<>();
        final Map<Long,ContactRegistration> registrations = new HashMap<>();
        final List<DirectionEvidence> directions = new ArrayList<>();
        final Map<Long,CallRow> calls = new LinkedHashMap<>();
        final Map<Long,Message> callMessages = new LinkedHashMap<>();
        final Map<Long,LinkedCallMessage> linkedCallMessages = new HashMap<>();
        long databaseVersion;
        int invalidCallRows;
        final Map<Long,GroupCallMessage> groupCallMessages = new HashMap<>();
        final List<ExportReceipt> exportReceipts = new ArrayList<>();
        final List<ExportReaction> exportReactions = new ArrayList<>();
        final Map<String, ExportRevision> exportRevisions = new HashMap<>();
        final Map<Long,String> groupsByRecipient = new HashMap<>();
        final Map<String,String> groupTitles = new HashMap<>();
        final Map<String,ExportGroup> exportGroups = new HashMap<>();
        final Set<String> groupIds = new HashSet<>();
        final Map<Long,String> threads = new LinkedHashMap<>();
        final Map<Long,String> historicalThreadAddresses = new HashMap<>();
        final Map<String,String> historicalNames = new HashMap<>();
        final Set<String> conflictingHistoricalNames = new HashSet<>();
        final Map<String,Message> messages = new LinkedHashMap<>();
        final Map<Long,Declaration> attachments = new HashMap<>();
        final Map<FrameKey,Long> frames = new HashMap<>();
        final Set<Long> recipientIds = new HashSet<>();
        final MessageSink messageSink;
        final LegacyExportDiagnostic.Counts diagnostics;
        final ExportSink exportSink;
        final LegacyPublicOwnerEvidence ownerEvidence;
        final Set<Long> quotedParents = new HashSet<>();
        final Set<Long> usedThreads = new HashSet<>();
        int count, catalogCount, messageCount;
        long bytes, text;
        long exportText;
        boolean canExport = true;
        boolean hasQuotedMedia;
        ExportGap exportGap = ExportGap.NONE;

        State(MessageSink messageSink, LegacyExportDiagnostic.Counts diagnostics, ExportSink exportSink) {
            this.exportSink = exportSink;
            this.ownerEvidence = exportSink == null ? null : new LegacyPublicOwnerEvidence();
            this.messageSink = messageSink;
            this.diagnostics = diagnostics;
        }
        boolean containsMessage(String key) throws IOException {
            return messageSink == null ? messages.containsKey(key) : messageSink.contains(key);
        }

        void statement(BackupFrame.Statement stmt) throws IOException {
            String sql = stmt.sql.trim();
            require(sql.length() <= StrictLegacySqlProjection.MAX_SQL, "Legacy statement limit exceeded");
            var ddl = CREATE.matcher(sql);
            var dml = INSERT.matcher(sql);
            boolean declaration = ddl.find();
            if (!declaration && !dml.find()) return;
            String tail = sql.substring(declaration ? ddl.end() : dml.end());
            var id = StrictLegacySqlProjection.ident(tail);
            require(id != null, "Invalid table identifier");
            String table = id.name.toLowerCase(Locale.ROOT);
            boolean exportAux = exportSink != null && (table.equals("reaction") || table.equals("group_receipts"));
            if (!declaration && UNMAPPED_HISTORY.contains(table)) {
                observeUnmappedTable(table);
                if (!exportAux) observeUnmappedExportTable(table);
                if (canExport) block(ExportGap.MESSAGE_DETAILS);
            }
            boolean identityTable = ownerEvidence != null && table.equals("identities");
            boolean historicalNamesTable = table.equals("recipient_preferences");
            if (!identityTable && !exportAux && !TRACKED.contains(table)) return;
            String rest = tail.substring(id.length).trim();
            Row row;
            try {
                row = statementRow(table, rest, declaration, stmt.parameters);
            } catch (BackupException unsupported) {
                if (exportAux) {
                    if (!declaration) observeUnmappedExportTable(table);
                    return;
                }
                if (historicalNamesTable) return;
                if (!identityTable) throw unsupported;
                ownerEvidence.ignoreRows();
                return;
            }
            if (row == null) return;
            if (identityTable) {
                try { ownerEvidence.add(row.address("address"), row.string(64, "identity_key")); }
                catch (BackupException unsupported) { ownerEvidence.ignoreRows(); }
                return;
            }
            if (historicalNamesTable) {
                try { acceptHistoricalName(row); }
                catch (BackupException unusableName) { /* Optional display metadata. */ }
                return;
            }
            require(++count <= (messageSink == null ? MAX_SNAPSHOT_ROWS : MAX_PAGED_ROWS),
                    "Legacy row budget exceeded");
            if (!table.equals("sms") && !table.equals("mms") && !table.equals("message")) {
                require(++catalogCount <= MAX_CATALOG_ROWS, "Legacy catalog budget exceeded");
            }
            if (exportAux) {
                try { acceptAux(table, row); }
                catch (BackupException unsupported) { observeUnmappedExportTable(table); }
                return;
            }
            accept(table, row);
        }

        private void acceptHistoricalName(Row row) throws IOException {
            String address = row.string(128, "recipient_ids");
            if (address == null || address.isBlank() || conflictingHistoricalNames.contains(address)) return;
            String name = first(row.text("system_display_name"), row.text("signal_profile_name"));
            if (name == null) return;
            if (!historicalNames.containsKey(address)
                    && historicalNames.size() + conflictingHistoricalNames.size() >= MAX_CATALOG_ROWS) return;
            String previous = historicalNames.putIfAbsent(address, name);
            if (previous != null && !previous.equals(name)) {
                historicalNames.remove(address);
                conflictingHistoricalNames.add(address);
            }
        }

        private void acceptAux(String table, Row row) throws IOException {
            boolean split = columns.containsKey("mms") && !columns.containsKey("message");
            if (table.equals("reaction")) {
                // Split stores can distinguish SMS and MMS with the same row ID.
                if (split) { observeUnmappedExportTable(table); return; }
                Long message = row.integer("message_id");
                Long author = row.integer("author_id");
                Long sent = row.integer("date_sent");
                Long received = row.integer("date_received");
                String emoji = row.string(128, "emoji");
                if (message == null || message <= 0 || author == null || author <= 0 || sent == null
                        || sent < 0 || received == null || received < 0 || emoji == null || emoji.isBlank()) {
                    observeUnmappedExportTable(table);
                    return;
                }
                exportReactions.add(new ExportReaction("message:" + message, author, emoji, sent, received));
                return;
            }
            Long message = row.integer("mms_id", "message_id");
            Long recipient = row.integer("address");
            Long status = row.integer("status");
            Long time = row.integer("timestamp");
            Long sealedSender = row.integer("unidentified");
            if (message == null || message <= 0 || recipient == null || recipient <= 0 || status == null
                    || status < -1 || status > 5 || time == null
                    || (sealedSender != null && sealedSender != 0 && sealedSender != 1)) {
                observeUnmappedExportTable(table);
                return;
            }
            exportReceipts.add(new ExportReceipt((split ? "mms:" : "message:") + message, recipient,
                    status.intValue(), Math.max(0L, time), Objects.equals(sealedSender, 1L)));
        }

        private Row statementRow(String table, String rest, boolean declaration,
                List<BackupFrame.SqlParameter> params) throws IOException {
            if (declaration) {
                require(params.isEmpty(), "Unexpected schema parameters");
                put(columns, table, StrictLegacySqlProjection.backupColumnNames(rest));
                return null;
            }
            List<String> names = columns.get(table);
            require(names != null, "Legacy row precedes its table");
            if (rest.startsWith("(")) {
                int end = rest.indexOf(')');
                require(end >= 0, "Unclosed legacy column list");
                var explicit = new ArrayList<String>();
                for (String part : rest.substring(1, end).split(",", -1)) {
                    String field = part.trim();
                    var ident = StrictLegacySqlProjection.ident(field);
                    require(ident != null && ident.length == field.length(), "Invalid legacy column name");
                    String name = ident.name.toLowerCase(Locale.ROOT);
                    require(names.contains(name) && !explicit.contains(name), "Invalid legacy column list");
                    explicit.add(name);
                }
                names = explicit;
                rest = rest.substring(end + 1).trim();
            }
            require(VALUES.matcher(rest).matches() && names.size() == params.size()
                    && rest.chars().filter(c -> c == '?').count() == names.size(), "Invalid legacy row arity");
            return new Row(names, params);
        }

        void accept(String table, Row row) throws IOException {
            if (table.equals("groups")) {
                String group = row.text("group_id");
                String title = row.text("title", "name");
                if (group != null) {
                    require(groupIds.add(group), "Duplicate legacy group");
                    if (title != null) put(groupTitles, group, title);
                    var key = row.blob("master_key");
                    var snapshot = row.blob("decrypted_group");
                    if (group.matches("__signal_group__v2__![0-9a-fA-F]{64}") && key != null && key.length == 32
                            && snapshot != null) {
                        try {
                            var state = LegacyGroupEvidence.read(snapshot);
                            var member = row.integer("is_member");
                            var revision = row.integer("revision");
                            if ((revision == null || revision == state.revision())
                                    && (member == null || member == 0 || member == 1)) {
                                exportGroups.put(group, new ExportGroup(key, state, member == null || member == 1));
                            }
                        } catch (BackupException unsupported) {
                            // This group remains browseable. No group snapshot can be synthesized from its title.
                        }
                    }
                }
                return;
            }
            long id = row.number("_id");
            switch (table) {
                case "recipient" -> {
                    require(recipientIds.add(id), "Duplicate recipient");
                    String name = first(row.text("system_display_name", "system_joined_name"),
                            join(row.text("system_given_name"), row.text("system_family_name")),
                            row.text("signal_profile_joined_name", "profile_joined_name"),
                            join(row.text("signal_profile_name", "profile_given_name"),
                                    row.text("signal_profile_family_name", "profile_family_name")),
                            row.text("phone", "e164"), row.text("uuid", "aci"));
                    if (name != null) recipients.put(id, name);
                    if (exportSink != null) recordPhoneClaims(id, row);
                    var state = row.get("registered");
                    var time = row.get("unregistered_timestamp");
                    boolean registered = state != null && state.type == BackupFrame.SqlParameter.Type.INTEGER
                            && Objects.equals(state.value, 1L);
                    long unregisteredAt = time != null && time.type == BackupFrame.SqlParameter.Type.INTEGER
                            ? Math.max(0, (Long) time.value) : 0;
                    if (registered || unregisteredAt != 0) {
                        registrations.put(id, new ContactRegistration(registered, unregisteredAt));
                    }
                    String aci = row.text("aci", "uuid");
                    if (aci != null && aci.matches("(?i)[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")) {
                        acis.put(id, UUID.fromString(aci));
                    }
                    String group = row.text("group_id");
                    if (group != null) groupsByRecipient.put(id, group);
                }
                case "thread" -> {
                    String peer = row.address("recipient_id", "thread_recipient_id", "recipient_ids");
                    require(peer != null, "Legacy thread has no recipient");
                    put(threads, id, peer);
                    if (row.get("recipient_id", "thread_recipient_id") == null) {
                        var raw = row.get("recipient_ids");
                        if (raw != null && raw.type == BackupFrame.SqlParameter.Type.STRING) {
                            String address = (String) raw.value;
                            if (address.length() <= 128) historicalThreadAddresses.put(id, address);
                        }
                    }
                }
                case "call" -> {
                    Long deleted = row.integer("deletion_timestamp");
                    if (deleted != null && deleted > 0) break;
                    Long callId = row.integer("call_id");
                    Long peer = row.integer("peer");
                    Long time = row.integer("timestamp");
                    Long type = row.integer("type");
                    if (callId != null && peer != null && peer > 0 && (time == null || time >= 0) && type != null) {
                        require(calls.size() < MAX_CATALOG_ROWS, "Legacy call budget exceeded");
                        put(calls, id, new CallRow(id, callId, peer, time, type,
                                row.integer("direction"), row.integer("event"), row.integer("read"), row.integer("message_id"),
                                optionalCallRinger(row)));
                    } else {
                        invalidCallRows++;
                    }
                }
                case "sms", "mms", "message" -> {
                    String key = table + ":" + id;
                    Long received = row.integer("date_received", "date");
                    Long sent = row.integer("date_sent", "date");
                    require((received != null || sent != null) && (sent == null || sent >= 0)
                            && (received == null || received >= 0), "Invalid message time");
                    // An address-based SMS/MMS row has no account recipient ID. Retain the
                    // incoming display address separately, including purely numeric addresses.
                    var addressParam = row.get("address");
                    boolean addressBased = row.get("from_recipient_id", "recipient_id") == null
                            && addressParam != null && addressParam.type == BackupFrame.SqlParameter.Type.STRING;
                    Long sender = addressBased ? null
                            : parseId(row.address("from_recipient_id", "recipient_id", "address"));
                    String body = row.string(64 * 1024, "body");
                    long thread = row.number("thread_id");
                    long type = row.number("type", "msg_box");
                    String display = addressBased && (type & 0x1fL) == 20
                            ? (String) addressParam.value : null;
                    if (display != null && (display.length() > 128 || display.isBlank())) display = null;
                    var message = new Message(key, thread, sent == null ? received : sent,
                            received == null ? sent : received, type, sender, body, display);
                    if (!table.equals("sms") && (isIndividualCall(message.type())
                            || (table.equals("message") && message.type() == 12))) {
                        require(callMessages.size() < MAX_CATALOG_ROWS, "Legacy call message budget exceeded");
                        put(callMessages, id, message);
                        if (message.type() == 12) storeGroupCallMessage(id, row);
                        else linkedCallMessages.put(id, new LinkedCallMessage(row.integer("date_sent"), row.integer("read")));
                    } else {
                        captureRow(row, message, sent, received);
                        observeMessage(table, row, message, sent, received);
                        retainDirections(table, row, message, sent, received);
                    }
                    require(++messageCount <= MAX_PAGED_MESSAGES, "Legacy message budget exceeded");
                    usedThreads.add(thread);
                    require(usedThreads.size() <= MAX_CATALOG_ROWS, "Legacy catalog budget exceeded");
                    if (messageSink == null) {
                        if (body != null) text += body.length();
                        require(text <= 16L * 1024 * 1024, "Legacy text budget exceeded");
                        put(messages, key, message);
                    } else {
                        messageSink.accept(message);
                    }
                }
                case "part", "attachment" -> {
                    boolean quoted = row.hasData("quote");
                    if (quoted) {
                        hasQuotedMedia = true;
                        if (diagnostics != null) diagnostics.count(Feature.QUOTED_MEDIA);
                    }
                    Long length = row.integer("data_size", "size");
                    Long parent = row.integer("message_id"), oldParent = row.integer("mid");
                    require((parent != null || oldParent != null)
                            && (parent == null || oldParent == null || parent.equals(oldParent)),
                            "Invalid legacy media parent");
                    if (exportSink != null && quoted) quotedParents.add(parent == null ? oldParent : parent);
                    String mime = mediaType(row.text("content_type", "ct"));
                    put(attachments, id, new Declaration(id, row.integer("unique_id"),
                            parent == null ? oldParent : parent, length == null ? 0 : length,
                            row.integer("display_order", "seq"), mime.toLowerCase(Locale.ROOT),
                            row.text("file_name", "name"), row.mediaFileEvidence(), quoted,
                            quoted ? row.text("quote_target_content_type") : null));
                }
                default -> throw new AssertionError(table);
            }
        }

        Source finish(String digest, byte[] pool) throws IOException {
            boolean sms = columns.containsKey("sms"), mms = columns.containsKey("mms");
            boolean msg = columns.containsKey("message"), part = columns.containsKey("part");
            boolean attachment = columns.containsKey("attachment");
            // The v168 migration merged sms into mms. The table kept its mms name until v174.
            boolean usesMmsTable = mms && !msg && part && !attachment;
            if (!(usesMmsTable || (msg && !sms && !mms && part != attachment)) || !columns.containsKey("thread")) {
                throw new BackupException.UnsupportedProfile("Unsupported or ambiguous legacy table layout");
            }
            for (long thread : usedThreads)
                require(threads.containsKey(thread), "Legacy message has no thread");

            List<Declaration> sorted = new ArrayList<>(attachments.values());
            sorted.sort(Comparator.comparingLong((Declaration d) -> d.order == null ? d.row : d.order)
                    .thenComparingLong(Declaration::row));
            List<Media> media = new ArrayList<>();
            List<MediaSlot> slots = new ArrayList<>();
            int missingMedia = 0;
            for (Declaration item : sorted) {
                String parent = (usesMmsTable ? "mms:" : "message:") + item.parent;
                require(containsMessage(parent), "Legacy media has no parent message");
                var frame = new FrameKey(item.row, item.unique == null ? 0 : item.unique);
                Long actual = frames.remove(frame);
                if (actual == null && item.unique == null) {
                    frame = new FrameKey(item.row, -1);
                    actual = frames.remove(frame);
                }
                if (actual == null) {
                    // Signal can emit the database row, then omit its unavailable file.
                    require(item.size == 0 || item.file != FileEvidence.UNKNOWN,
                            "Legacy media identity or size mismatch");
                    missingMedia++;
                    slots.add(new MediaSlot(parent, false, item.mime, item.name, item.quoted, item.quoteTargetMime));
                    continue;
                }
                // The exporter can recalculate the size of a file. The matching authenticated
                // frame and verified payload, rather than its stale database length, own the size.
                require(item.size == actual || item.file == FileEvidence.LOCAL_PATH,
                        "Legacy media identity or size mismatch");
                if (actual > 0) {
                    media.add(new Media(item.row, frame.unique, parent, actual, item.mime, item.name));
                    slots.add(new MediaSlot(parent, true, item.mime, item.name, item.quoted, item.quoteTargetMime));
                } else if (item.quoted) {
                    slots.add(new MediaSlot(parent, false, item.mime, item.name, true, item.quoteTargetMime));
                }
            }
            require(frames.isEmpty(), "Unmatched binary frame");

            var names = new LinkedHashMap<Long,String>();
            boolean addressBased = !columns.containsKey("recipient");
            for (var entry : threads.entrySet()) {
                var peer = parseId(entry.getValue());
                String group = peer == null ? entry.getValue() : groupsByRecipient.get(peer);
                String title = group == null ? null : groupTitles.get(group);
                String historicalAddress = addressBased ? historicalThreadAddresses.get(entry.getKey()) : null;
                if (title == null && historicalAddress != null) title = historicalNames.get(historicalAddress);
                if (title == null) title = peer == null || historicalAddress != null
                        ? entry.getValue() : recipients.get(peer);
                if (title != null) names.put(entry.getKey(), title);
            }
            observeThreadEvidence();
            reconcileCallMigrationFields();
            var history = exportHistory(names, pool);
            if (exportSink != null) {
                var owner = ownerEvidence.find(acis, groupsByRecipient);
                var quoted = new HashSet<String>();
                for (long parent : quotedParents) quoted.add((usesMmsTable ? "mms:" : "message:") + parent);
                exportSink.catalog(new ExportCatalog(threads, acis, recipients, registrations, groupsByRecipient,
                        exportGroups, quoted, pool == null ? null : pool.clone(), owner.aci(), owner.conflict(),
                        List.copyOf(exportReceipts), List.copyOf(exportReactions), exportCallLinks(),
                        Map.copyOf(exportRevisions), uniquePhoneContacts(), Set.copyOf(recipientIds),
                        Map.copyOf(recipientPhones)));
            }
            return new Source(digest, List.copyOf(messages.values()), messageCount, List.copyOf(media),
                    Map.copyOf(names), Map.copyOf(recipients), missingMedia, retainedCalls(),
                    history, missingMedia > 0 || hasQuotedMedia ? List.copyOf(slots) : List.of(), exportGap);
        }

        private void recordPhoneClaims(long id, Row row) throws IOException {
            Long e164 = parseE164(row.text("e164"));
            Long oldPhone = parseE164(row.text("phone"));
            if (e164 != null && !claimedPhones.add(e164)) ambiguousPhones.add(e164);
            if (oldPhone != null && !oldPhone.equals(e164) && !claimedPhones.add(oldPhone)) {
                ambiguousPhones.add(oldPhone);
            }
            if (e164 != null && oldPhone != null && !e164.equals(oldPhone)) return;
            Long primary = e164 == null ? oldPhone : e164;
            if (primary != null) recipientPhones.put(id, primary);
        }

        private Map<Long, Long> uniquePhoneContacts() {
            var eligible = new HashMap<Long, Long>();
            for (var entry : recipientPhones.entrySet()) {
                long id = entry.getKey();
                long e164 = entry.getValue();
                if (!acis.containsKey(id) && !groupsByRecipient.containsKey(id) && !ambiguousPhones.contains(e164)) {
                    eligible.put(id, e164);
                }
            }
            return Map.copyOf(eligible);
        }

        private static Long parseE164(String phone) {
            if (phone == null || !E164.matcher(phone).matches()) return null;
            return Long.valueOf(phone.startsWith("+") ? phone.substring(1) : phone);
        }

        private static Long optionalCallRinger(Row row) throws IOException {
            try { return row.integer("ringer"); }
            catch (BackupException malformed) { return -1L; }
        }

        private void storeGroupCallMessage(long id, Row row) throws IOException {
            if (exportSink == null || row.hasData("expires_in", "expire_started", "remote_deleted",
                    "deleted_by", "original_message_id", "latest_revision_id")) return;
            try {
                var author = row.integer("from_recipient_id");
                var read = row.integer("read");
                if (author != null && author > 0 && read != null && (read == 0 || read == 1)) {
                    put(groupCallMessages, id, new GroupCallMessage(author, read));
                }
            } catch (BackupException malformed) {
                // The linked call stays in the viewer. Its modern export needs these typed fields.
            }
        }

        private void reconcileCallMigrationFields() {
            List<String> callColumns = columns.getOrDefault("call", List.of());
            boolean preV182 = databaseVersion >= 170 && databaseVersion < 182 && !callColumns.contains("timestamp");
            boolean preV221 = databaseVersion >= 170 && databaseVersion < 221 && !callColumns.contains("read");
            if (!preV182 && !preV221) return;
            calls.replaceAll((id, call) -> {
                if (call.type != 0 && call.type != 1) return call;
                var message = callMessages.get(call.messageId);
                var evidence = linkedCallMessages.get(call.messageId);
                if (message == null || evidence == null
                        || !Objects.equals(parseId(threads.get(message.thread())), call.peer)) return call;
                // Signal's V182 migration copies the linked message's date_sent. V221 defaults read
                // to true except for incoming missed calls, where it copies the linked message's read.
                Long time = preV182 ? evidence.sent : call.time;
                Long read = call.read;
                if (preV221) {
                    read = Objects.equals(call.state, 3L) && Objects.equals(call.direction, 0L)
                            ? evidence.read : Long.valueOf(1);
                }
                return new CallRow(call.id, call.callId, call.peer, time, call.type, call.direction,
                        call.state, read, call.messageId, call.ringer);
            });
        }

        private boolean hasUsableCallFields(CallRow call) {
            if (call.time == null || call.time < 0) return false;
            if (call.type != 0 && call.type != 1) return true;
            return Objects.equals(call.read, 0L) || Objects.equals(call.read, 1L);
        }
        private List<ExportCallLink> exportCallLinks() {
            for (int i = 0; i < invalidCallRows; i++) exportSink.omitCall(CallExportIssue.INVALID_ROW);
            var links = new ArrayList<ExportCallLink>();
            var linked = new HashSet<Long>();
            var linkCounts = new HashMap<Long, Integer>();
            var byAci = new HashMap<UUID, Long>();
            if (!groupCallMessages.isEmpty()) {
                acis.forEach((recipient, aci) -> {
                    if (!groupsByRecipient.containsKey(recipient)) byAci.merge(aci, recipient, Math::min);
                });
            }
            for (var call : calls.values()) {
                if (call.messageId != null) linkCounts.merge(call.messageId, 1, Integer::sum);
            }
            for (var call : calls.values()) {
                var message = call.messageId == null ? null : callMessages.get(call.messageId);
                if (message == null) {
                    exportSink.omitCall(call.messageId == null ? CallExportIssue.MISSING_LINK : CallExportIssue.UNMATCHED_MESSAGE);
                    continue;
                }
                if (!hasUsableCallFields(call)) {
                    exportSink.omitCall(CallExportIssue.TIME_OR_READ);
                    continue;
                }
                if (!Objects.equals(parseId(threads.get(message.thread())), call.peer)) {
                    exportSink.omitCall(CallExportIssue.PEER_MISMATCH);
                    continue;
                }
                if (call.type == 3 && message.type() == 12) {
                    Integer linkCount = linkCounts.get(call.messageId);
                    if (!Objects.equals(linkCount, 1)) {
                        exportSink.omitCall(CallExportIssue.GROUP_LINK);
                        continue;
                    }
                    var group = linkedGroupCall(call, message, linkCount, byAci);
                    if (group == null) {
                        exportSink.omitCall(CallExportIssue.GROUP_DETAILS);
                    } else {
                        links.add(new ExportCallLink(group, message.thread()));
                    }
                    continue;
                }
                if (message.type() == 12 || (call.type != 0 && call.type != 1)) {
                    exportSink.omitCall(CallExportIssue.UNSUPPORTED_VARIANT);
                    continue;
                }
                if (call.direction == null || call.direction < 0 || call.direction > 1
                        || call.state == null || !Set.of(0L, 1L, 2L, 3L, 6L, 8L, 10L).contains(call.state)) {
                    exportSink.omitCall(CallExportIssue.INDIVIDUAL_STATE);
                    continue;
                }
                if (!linked.add(call.messageId)) {
                    exportSink.omitCall(CallExportIssue.DUPLICATE);
                    continue;
                }
                links.add(new ExportCallLink(new ExportCall(call.callId, call.peer, call.time, message.sent(),
                        message.received(), call.type, call.direction, call.state, Objects.equals(call.read, 1L)), message.thread()));
            }
            for (long message : callMessages.keySet()) {
                if (!linkCounts.containsKey(message)) exportSink.omitCall(CallExportIssue.UNLINKED_MESSAGE);
            }
            return List.copyOf(links);
        }

        private ExportCall linkedGroupCall(CallRow call, Message message, int links, Map<UUID, Long> byAci) {
            var details = groupCallMessages.get(call.messageId);
            String groupId = groupsByRecipient.get(call.peer);
            if (links != 1 || details == null || groupId == null || !exportGroups.containsKey(groupId)
                    || !verifiedIndividual(details.author) || (call.ringer != null && !verifiedIndividual(call.ringer))
                    || call.state == null || call.state < 0 || call.state > 10 || call.state == 4) return null;
            try {
                var body = LegacyGroupCallEvidence.read(message.body());
                Long starter = body.starter() == null ? null : byAci.get(body.starter());
                if (body.starter() != null && starter == null) return null;
                var group = new ExportGroupCall(details.author, call.ringer, starter, body.ended());
                return new ExportCall(call.callId, call.peer, call.time, message.sent(), message.received(),
                        call.type, 0, call.state, details.read == 1, group);
            } catch (IOException malformed) {
                return null;
            }
        }

        private boolean verifiedIndividual(long id) {
            return acis.containsKey(id) && !groupsByRecipient.containsKey(id);
        }
        private void observeUnmappedTable(String table) {
            if (diagnostics == null) return;
            switch (table) {
                case "reaction" -> diagnostics.count(Feature.REACTION);
                case "mention" -> diagnostics.count(Feature.MENTION);
                case "group_receipts" -> diagnostics.count(Feature.GROUP_RECEIPTS);
                case "poll" -> diagnostics.count(Feature.POLL);
                case "poll_vote" -> diagnostics.count(Feature.POLL_VOTE);
                default -> {}
            }
        }

        private void observeMessage(String table, Row row, Message message, Long sent, Long received) {
            if (diagnostics == null) return;
            var from = row.get("from_recipient_id");
            var to = row.get("to_recipient_id");
            var deleted = row.get("remote_deleted");
            if (!hasExportFields(table, sent, received, from, to, deleted)) {
                diagnostics.count(Feature.DIRECTION_FIELDS);
            }
            if (!exportableType(message.type())) diagnostics.count(Feature.MESSAGE_TYPE);
            if (deleted != null && deleted.type == BackupFrame.SqlParameter.Type.INTEGER && (Long) deleted.value > 0) {
                return;
            }
            if (row.hasData("expires_in")) diagnostics.count(Feature.TIMER);
            if (row.hasData("view_once")) diagnostics.count(Feature.VIEW_ONCE);
            if (row.hasData("story_type", "parent_story_id")) diagnostics.count(Feature.STORY);
            if (row.hasData("original_message_id", "latest_revision_id")) diagnostics.count(Feature.EDIT);
            if (row.hasData("shared_contacts")) diagnostics.count(Feature.CONTACT_SHARE);
            if (row.hasData("link_previews")) diagnostics.count(Feature.LINK_PREVIEW);
            if (row.hasData("message_ranges")) diagnostics.count(Feature.TEXT_RANGES);
            if (row.hasData("message_extras")) diagnostics.count(Feature.EXTRA_FIELDS);
            try {
                quote(row);
            } catch (IOException unsupported) {
                diagnostics.count(Feature.QUOTE_UNSUPPORTED);
            }
        }

        private void observeThreadEvidence() {
            if (diagnostics == null) return;
            var missingContacts = new HashSet<Long>();
            for (long thread : usedThreads) {
                Long peer = parseId(threads.get(thread));
                if (peer == null) continue;
                String group = groupsByRecipient.get(peer);
                if (group != null) {
                    if (!exportGroups.containsKey(group)) diagnostics.count(Feature.GROUP);
                } else if (!acis.containsKey(peer) && missingContacts.add(peer)) {
                    diagnostics.count(Feature.MISSING_IDENTITY);
                }
            }
        }

        private static boolean hasExportFields(String table, Long sent, Long received,
                BackupFrame.SqlParameter from, BackupFrame.SqlParameter to, BackupFrame.SqlParameter deleted) {
            return table.equals("message") && sent != null && received != null
                    && from != null && from.type == BackupFrame.SqlParameter.Type.INTEGER
                    && to != null && to.type == BackupFrame.SqlParameter.Type.INTEGER
                    && (deleted == null || deleted.type == BackupFrame.SqlParameter.Type.INTEGER);
        }

        private static boolean exportableType(long type) {
            return type == (SECURE_PUSH | 20) || type == (SECURE_PUSH | 23);
        }

        private void captureRow(Row row, Message message, Long sent, Long received) throws IOException {
            if (exportSink == null) return;
            var from = row.get("from_recipient_id");
            var to = row.get("to_recipient_id");
            var deleted = row.get("remote_deleted");
            // Some upgraded split layouts retain typed addresses. A display alias cannot establish either endpoint.
            if (sent == null || received == null || from == null || from.type != BackupFrame.SqlParameter.Type.INTEGER
                    || to == null || to.type != BackupFrame.SqlParameter.Type.INTEGER
                    || (Long) from.value <= 0 || (Long) to.value <= 0
                    || (deleted != null && deleted.type != BackupFrame.SqlParameter.Type.INTEGER)) {
                exportSink.omit(ExportOmission.DIRECTION);
                return;
            }
            boolean remoteDeleted = deleted != null && (Long) deleted.value > 0;
            if (!exportableType(message.type())) {
                var notice = simpleNotice(message.type());
                if (!remoteDeleted && notice != null && noticePayloadIsEmpty(row, message)
                        && !row.hasData("pinned_at", "pinned_until", "pinning_message_id", "deleted_by")) {
                    var duration = row.get("expires_in");
                    if (duration == null || (duration.type == BackupFrame.SqlParameter.Type.INTEGER
                            && (Long) duration.value == 0)) {
                        exportSink.add(new ExportRow(message, (Long) from.value, (Long) to.value,
                                false, false, null, null));
                        return;
                    }
                }
                boolean outgoing = isTimerChangeType(message.type(), true);
                if (!remoteDeleted && (outgoing || isTimerChangeType(message.type(), false))) {
                    Long timer = timerChangeDuration(row, message);
                    if (timer != null) {
                        exportSink.add(new ExportRow(message, (Long) from.value, (Long) to.value,
                                outgoing, false, null, timer));
                        return;
                    }
                }
                exportSink.omit(ExportOmission.TYPE);
                exportSink.messageTypeIssue(message.type());
                return;
            }
            var viewFlag = row.get("view_once");
            boolean viewOnce = !remoteDeleted && viewFlag != null
                    && viewFlag.type == BackupFrame.SqlParameter.Type.INTEGER && (Long) viewFlag.value == 1L;
            if (viewOnce && !isPlainViewOnceRow(row, message)) {
                exportSink.omit(ExportOmission.DETAILS);
                hasOtherUnsupportedDetails(row, exportSink, false);
                return;
            }
            if (!retainExportRevision(row, message, remoteDeleted)) return;
            List<ExportTextRange> ranges = List.of();
            if (!remoteDeleted && !viewOnce && row.hasData("message_ranges")) {
                var formatting = row.get("message_ranges");
                try {
                    if (formatting.type != BackupFrame.SqlParameter.Type.BLOB) throw new BackupException("Invalid ranges type");
                    ranges = LegacyBodyRanges.read((byte[]) formatting.value, message.body());
                } catch (IOException malformed) {
                    exportSink.omit(ExportOmission.DETAILS);
                    hasOtherUnsupportedDetails(row, exportSink, false);
                    return;
                }
            }
            boolean outgoing = message.type() == (SECURE_PUSH | 23);
            ExportTimer timer = null;
            if (!remoteDeleted && (!absentOrZero(row.get("expires_in")) || !absentOrZero(row.get("expire_started")))) {
                if (!outgoing && !viewOnce && !row.hasData("original_message_id", "latest_revision_id")) {
                    timer = ordinaryIncomingTimer(row, message.received());
                }
                if (timer == null) {
                    exportSink.omit(ExportOmission.DETAILS);
                    exportSink.messageDetailIssue(MessageDetailIssue.TIMER);
                    hasOtherUnsupportedDetails(row, exportSink, viewOnce, !viewOnce, true);
                    return;
                }
            }
            if (!remoteDeleted && hasOtherUnsupportedDetails(row, exportSink, viewOnce, !viewOnce, timer != null)) {
                exportSink.omit(ExportOmission.DETAILS);
                return;
            }
            ExportQuote result;
            try {
                result = remoteDeleted ? null : quote(row);
            } catch (IOException unsupported) {
                exportSink.omit(ExportOmission.QUOTE);
                exportSink.quoteIssue(unsupported instanceof QuoteExportRefusal refusal
                        ? refusal.issue : QuoteExportIssue.MALFORMED_FIELDS);
                result = null;
            }
            exportSink.add(new ExportRow(message, (Long) from.value, (Long) to.value,
                    outgoing, remoteDeleted, result, null, viewOnce, ranges, timer));
        }

        private static boolean absentOrZero(BackupFrame.SqlParameter value) {
            return value == null || (value.type == BackupFrame.SqlParameter.Type.INTEGER && (Long) value.value == 0);
        }

        private static ExportTimer ordinaryIncomingTimer(Row row, long received) {
            var duration = row.get("expires_in");
            var start = row.get("expire_started");
            var read = row.get("read");
            if (duration == null || duration.type != BackupFrame.SqlParameter.Type.INTEGER
                    || (Long) duration.value <= 0 || read == null || read.type != BackupFrame.SqlParameter.Type.INTEGER
                    || ((Long) read.value != 0 && (Long) read.value != 1)
                    || (start != null && (start.type != BackupFrame.SqlParameter.Type.INTEGER || (Long) start.value < 0))) {
                return null;
            }
            long durationMs = (Long) duration.value;
            boolean wasRead = (Long) read.value == 1;
            long startMs = start == null ? 0 : (Long) start.value;
            if (startMs == 0 && wasRead) {
                if (received <= 0) return null;
                startMs = received;
            }
            if (startMs > Long.MAX_VALUE - durationMs) return null;
            return new ExportTimer(durationMs, startMs == 0 ? null : startMs, wasRead);
        }

        private static boolean isPlainViewOnceRow(Row row, Message message) {
            var quote = row.get("quote_id");
            return (message.body() == null || message.body().isEmpty())
                    && (quote == null || (quote.type == BackupFrame.SqlParameter.Type.INTEGER && (Long) quote.value == 0))
                    && !row.hasData("quote_author", "quote_body", "quote_missing", "quote_type",
                            "quote_mentions", "quote_body_ranges", "original_message_id", "latest_revision_id",
                            "expire_started", "pinned_at", "pinned_until", "pinning_message_id", "deleted_by");
        }

        private static Long timerChangeDuration(Row row, Message message) {
            var duration = row.get("expires_in");
            if (duration == null || duration.type != BackupFrame.SqlParameter.Type.INTEGER
                    || (Long) duration.value < 0 || !noticePayloadIsEmpty(row, message)) return null;
            return (Long) duration.value;
        }

        private static boolean noticePayloadIsEmpty(Row row, Message message) {
            var quote = row.get("quote_id");
            if ((message.body() != null && !message.body().isEmpty())
                    || (quote != null && (quote.type != BackupFrame.SqlParameter.Type.INTEGER || (Long) quote.value != 0))
                    || row.hasData("expire_started", "quote_author", "quote_body", "quote_missing", "quote_type",
                            "quote_mentions", "quote_body_ranges", "original_message_id", "latest_revision_id")) return false;
            for (var issue : MESSAGE_DETAIL_ISSUES) {
                if (issue != MessageDetailIssue.TIMER && row.hasData(issue.fields)) return false;
            }
            return true;
        }

        private void observeUnmappedExportTable(String table) {
            if (exportSink == null) return;
            exportSink.omit(switch (table) {
                case "reaction" -> ExportOmission.REACTIONS;
                case "mention" -> ExportOmission.MENTIONS;
                case "group_receipts" -> ExportOmission.GROUP_RECEIPTS;
                case "poll" -> ExportOmission.POLLS;
                case "poll_vote" -> ExportOmission.POLL_VOTES;
                default -> throw new IllegalArgumentException("Unrecognized export table");
            });
        }

        private boolean retainExportRevision(Row row, Message message, boolean remoteDeleted) throws IOException {
            if (!row.hasData("original_message_id", "latest_revision_id")) return true;
            try {
                var original = row.integer("original_message_id");
                var latest = row.integer("latest_revision_id");
                if (!remoteDeleted && message.key().startsWith("message:") && exportRevisions.size() < 4096
                        && (original == null || original >= 0) && (latest == null || latest >= 0)) {
                    var link = new ExportRevision(revisionKey(original), revisionKey(latest));
                    if (!message.key().equals(link.original()) && !message.key().equals(link.latest())) {
                        exportRevisions.put(message.key(), link);
                        return true;
                    }
                }
            } catch (BackupException malformed) {
                // Keep ambiguous edit records out of the generated history.
            }
            exportSink.omit(ExportOmission.EDITS);
            return false;
        }

        private static String revisionKey(Long id) {
            return id == null || id == 0 ? null : "message:" + id;
        }

        private static boolean hasUnsupportedDetails(Row row) {
            return hasOtherUnsupportedDetails(row, null, false) || row.hasData("original_message_id", "latest_revision_id");
        }

        private static boolean hasOtherUnsupportedDetails(Row row, ExportSink diagnostics, boolean viewOnce) {
            return hasOtherUnsupportedDetails(row, diagnostics, viewOnce, false, false);
        }

        private static boolean hasOtherUnsupportedDetails(Row row, ExportSink diagnostics, boolean viewOnce,
                                                           boolean rangesValidated, boolean timerValidated) {
            boolean unsupported = false;
            for (var issue : MESSAGE_DETAIL_ISSUES) {
                if (viewOnce && issue == MessageDetailIssue.VIEW_ONCE) continue;
                if (rangesValidated && issue == MessageDetailIssue.TEXT_RANGES) continue;
                if (timerValidated && issue == MessageDetailIssue.TIMER) continue;
                if (row.hasData(issue.fields)) {
                    if (diagnostics == null) return true;
                    diagnostics.messageDetailIssue(issue);
                    unsupported = true;
                }
            }
            return unsupported;
        }

        private void retainDirections(String table, Row row, Message message, Long sent, Long received) {
            if (!canExport) return;
            var from = row.get("from_recipient_id");
            var to = row.get("to_recipient_id");
            var deleted = row.get("remote_deleted");
            long type = message.type();
            exportText += message.body() == null ? 0L : message.body().length() * 3L;
            if (row.get("from_recipient_id", "recipient_id") == null && row.get("address") != null) {
                block(ExportGap.IDENTITY);
                return;
            }
            if (!hasExportFields(table, sent, received, from, to, deleted)) {
                block(ExportGap.MESSAGE_DETAILS);
                return;
            }
            if (!exportableType(type)) {
                block(ExportGap.MESSAGE_TYPE);
                return;
            }
            if (directions.size() >= 100_000 || exportText > (24L << 20)) {
                block(ExportGap.CAPTURE_LIMIT);
                return;
            }
            boolean remoteDeleted = deleted != null && (Long) deleted.value > 0;
            try {
                if (!remoteDeleted && hasUnsupportedDetails(row)) {
                    block(ExportGap.MESSAGE_DETAILS);
                    return;
                }
                var quote = remoteDeleted ? null : quote(row);
                if (quote != null && quote.body() == null) {
                    block(ExportGap.QUOTE);
                    return;
                }
                directions.add(new DirectionEvidence(message, (Long) from.value, (Long) to.value,
                        type == (SECURE_PUSH | 23), remoteDeleted, quote));
            } catch (IOException unsupported) {
                block(ExportGap.QUOTE);
            }
        }

        private static ExportQuote quote(Row row) throws IOException {
            Long target = row.integer("quote_id");
            if (target == null || target == 0) return null;
            Long author = row.integer("quote_author");
            Long type = row.integer("quote_type");
            if (target < -1) throw new QuoteExportRefusal(QuoteExportIssue.MALFORMED_FIELDS);
            if (author == null || author <= 0) throw new QuoteExportRefusal(QuoteExportIssue.MISSING_AUTHOR);
            if (type != null && type != 0) throw new QuoteExportRefusal(QuoteExportIssue.UNSUPPORTED_TYPE);
            if (row.hasData("quote_mentions", "quote_body_ranges")) {
                throw new QuoteExportRefusal(QuoteExportIssue.UNSUPPORTED_FORMATTING);
            }
            String body = row.string(64 * 1024, "quote_body");
            boolean missing = target == -1 || Objects.equals(row.integer("quote_missing"), 1L);
            return new ExportQuote(target, author, body == null || body.isBlank() ? null : body, missing);
        }

        private ExportHistory exportHistory(Map<Long,String> names, byte[] pool) throws IOException {
            if (!canExport) return null;
            if (hasQuotedMedia) return block(ExportGap.QUOTE);
            if (directions.isEmpty()) return block(ExportGap.IDENTITY);
            Long self = null;
            var chats = new LinkedHashMap<Long, ExportChat>();
            var messages = new ArrayList<ExportMessage>(directions.size());
            var contacts = new LinkedHashMap<Long, ExportContact>();
            var messageKeys = new HashSet<List<Long>>();
            // An outgoing row identifies self. An incoming direct row also supplies the local destination.
            for (var entry : directions) {
                Long peer = parseId(threads.get(entry.message.thread()));
                if (peer == null) return block(ExportGap.IDENTITY);
                if (entry.outgoing && entry.to != peer) return block(ExportGap.IDENTITY);
                // A migrated sender in both fields is not an owner candidate. Use the streamed exporter.
                if (!entry.outgoing && entry.from == entry.to) return block(ExportGap.IDENTITY);
                if (!entry.outgoing && groupsByRecipient.containsKey(peer)) continue;
                if (!entry.outgoing && entry.from != peer) return block(ExportGap.IDENTITY);
                long candidate = entry.outgoing ? entry.from : entry.to;
                if (!acis.containsKey(candidate) || (self != null && self != candidate)) return block(ExportGap.IDENTITY);
                self = candidate;
            }
            if (self == null) return block(ExportGap.IDENTITY);
            for (var entry : directions) {
                if (!messageKeys.add(List.of(entry.message.thread(), entry.from, entry.message.sent()))) {
                    if (diagnostics != null) diagnostics.count(Feature.DUPLICATE);
                    return block(ExportGap.MESSAGE_DETAILS);
                }
            }
            for (var entry : directions) {
                long thread = entry.message.thread();
                long peer = parseId(threads.get(thread));
                String groupId = groupsByRecipient.get(peer);
                ExportGroup group = groupId == null ? null : exportGroups.get(groupId);
                if (groupId != null && group == null) return block(ExportGap.GROUP);
                if (entry.outgoing) {
                    if (entry.from != self || entry.to != peer) return block(ExportGap.IDENTITY);
                } else if (entry.from == self || entry.to != (group == null ? self : peer)) {
                    return block(ExportGap.IDENTITY);
                }
                if (!contact(entry.from, self, contacts)
                        || (group == null && !contact(peer, self, contacts))) return block(ExportGap.IDENTITY);
                if (entry.quote != null && (!contact(entry.quote.author(), self, contacts)
                        || (!entry.quote.missing() && !messageKeys.contains(
                                List.of(thread, entry.quote.author(), entry.quote.sent()))))) return block(ExportGap.QUOTE);
                chats.putIfAbsent(thread, new ExportChat(thread, peer, names.get(thread), group));
                messages.add(new ExportMessage(entry.message, entry.from, entry.outgoing, entry.remoteDeleted, entry.quote, null));
            }
            if (invalidCallRows > 0) return block(ExportGap.CALL);
            var exportedCalls = new ArrayList<ExportCall>(calls.size());
            var linkedCalls = new HashSet<Long>();
            boolean linkRequired = (databaseVersion >= 170 && databaseVersion < 182)
                    || columns.getOrDefault("call", List.of()).contains("message_id");
            for (var call : calls.values()) {
                if (!hasUsableCallFields(call) || !contact(call.peer, self, contacts) || call.peer == self || (call.type != 0 && call.type != 1)
                        || call.direction == null || call.direction < 0 || call.direction > 1
                        || call.state == null || (call.state != 1 && call.state != 2 && call.state != 3
                        && call.state != 10)) return block(ExportGap.CALL);
                var row = call.messageId == null ? null : callMessages.get(call.messageId);
                if (linkRequired && row == null) return block(ExportGap.CALL);
                if (call.messageId != null && (row == null || !linkedCalls.add(call.messageId)
                        || !Objects.equals(parseId(threads.get(row.thread())), call.peer))) return block(ExportGap.CALL);
                if (chats.values().stream().noneMatch(chat -> chat.peer() == call.peer)) {
                    Long thread = null;
                    for (var candidate : threads.entrySet()) {
                        if (!Objects.equals(parseId(candidate.getValue()), call.peer)) continue;
                        if (thread != null) return block(ExportGap.CALL);
                        thread = candidate.getKey();
                    }
                    if (thread == null) return block(ExportGap.CALL);
                    chats.put(thread, new ExportChat(thread, call.peer, names.get(thread), null));
                }
                exportedCalls.add(new ExportCall(call.callId, call.peer, call.time,
                        row == null ? call.time : row.sent(), row == null ? call.time : row.received(), call.type,
                        call.direction, call.state, Objects.equals(call.read, 1L)));
            }
            if (linkedCalls.size() != callMessages.size()) return block(ExportGap.CALL);
            UUID owner = acis.get(self);
            byte[] bound = null;
            try {
                if (pool != null) bound = LegacyOwnerBinding.deriveBackupId(owner, pool);
                return new ExportHistory(owner, List.copyOf(chats.values()), List.copyOf(messages),
                        List.copyOf(exportedCalls), Map.copyOf(contacts), bound);
            } catch (GeneralSecurityException problem) {
                throw new IOException("Could not verify legacy export account", problem);
            } finally {
                if (bound != null) Arrays.fill(bound, (byte) 0);
            }
        }

        private ExportHistory block(ExportGap gap) {
            exportGap = gap;
            canExport = false;
            directions.clear();
            return null;
        }

        private boolean contact(long id, long self, Map<Long, ExportContact> contacts) {
            if (id == self) return true;
            var aci = acis.get(id);
            if (aci == null || aci.equals(acis.get(self)) || groupsByRecipient.containsKey(id)) return false;
            contacts.putIfAbsent(id, new ExportContact(aci, recipients.get(id), registrations.getOrDefault(id, ContactRegistration.UNKNOWN)));
            return true;
        }

        private static boolean isIndividualCall(long type) {
            return type == 1 || type == 2 || type == 3 || type == 8 || type == 10 || type == 11;
        }

        private List<Call> retainedCalls() {
            List<Call> result = new ArrayList<>(calls.size());
            for (var row : calls.values()) {
                if (row.time == null || row.time < 0) continue;
                String type = legacyCallType(row.type);
                String direction = Objects.equals(row.direction, 0L) ? "Incoming"
                        : Objects.equals(row.direction, 1L) ? "Outgoing" : null;
                String state = legacyCallState(row.state);
                result.add(new Call("call:" + row.id + ":" + row.callId, row.time,
                        recipients.get(row.peer), type, direction, state));
            }
            return List.copyOf(result);
        }

        private static String legacyCallType(long type) {
            if (type == 0) return "Voice";
            if (type == 1) return "Video";
            if (type == 3) return "Group";
            if (type == 4) return "Call link";
            return null;
        }

        private static String legacyCallState(Long state) {
            if (Objects.equals(state, 0L)) return "Ongoing";
            if (Objects.equals(state, 1L)) return "Accepted";
            if (Objects.equals(state, 2L)) return "Not accepted";
            if (Objects.equals(state, 3L) || Objects.equals(state, 10L)) return "Missed";
            return null;
        }

        void charge(long size) throws IOException {
            require(size >= 0 && size <= MAX_MEDIA - bytes, "Legacy media budget exceeded");
            bytes += size;
        }
    }

    private record Row(List<String> names, List<BackupFrame.SqlParameter> params) {
        byte[] blob(String key) {
            var value = get(key);
            return value != null && value.type == BackupFrame.SqlParameter.Type.BLOB ? (byte[]) value.value : null;
        }

        boolean hasData(String... fields) {
            for (String field : fields) {
                var value = get(field);
                if (value != null && switch (value.type) {
                    case INTEGER -> (Long) value.value > 0;
                    case STRING -> !((String) value.value).isEmpty() && !value.value.equals("[]");
                    case BLOB -> ((byte[]) value.value).length > 0;
                    default -> true;
                }) return true;
            }
            return false;
        }

        BackupFrame.SqlParameter get(String... aliases) {
            for (String name : aliases) {
                int index = names.indexOf(name);
                if (index >= 0 && params.get(index).type != BackupFrame.SqlParameter.Type.NULL)
                    return params.get(index);
            }
            return null;
        }
        Long integer(String... aliases) throws IOException {
            var p = get(aliases);
            if (p == null) return null;
            require(p.type == BackupFrame.SqlParameter.Type.INTEGER, "Invalid legacy integer");
            return (Long) p.value;
        }
        long number(String... aliases) throws IOException {
            Long n = integer(aliases);
            require(n != null && n >= 0, "Missing or invalid legacy integer");
            return n;
        }
        String string(int limit, String... aliases) throws IOException {
            var p = get(aliases);
            if (p == null) return null;
            require(p.type == BackupFrame.SqlParameter.Type.STRING, "Invalid legacy text");
            String s = (String) p.value;
            require(s.length() <= limit && s.indexOf(0) < 0, "Legacy text limit exceeded");
            return s;
        }
        String text(String... aliases) throws IOException {
            String s = string(4096, aliases);
            if (s == null || s.isBlank()) return null;
            s = s.trim();
            return s.substring(0, s.offsetByCodePoints(0, Math.min(128, s.codePointCount(0, s.length()))));
        }
        FileEvidence mediaFileEvidence() throws IOException {
            if (!names.contains("_data") && !names.contains("data_file")) return FileEvidence.UNKNOWN;
            String file = string(4096, "_data", "data_file");
            return file == null || file.isEmpty() ? FileEvidence.UNAVAILABLE : FileEvidence.LOCAL_PATH;
        }
        String address(String... aliases) throws IOException {
            var p = get(aliases);
            if (p == null) return null;
            return p.type == BackupFrame.SqlParameter.Type.INTEGER ? p.value.toString() : text(aliases);
        }
    }

    private static <K,V> void put(Map<K,V> map, K key, V value) throws IOException {
        require(map.putIfAbsent(key, value) == null, "Duplicate legacy record");
    }
    private static String first(String... values) {
        for (String value : values) if (value != null) return value;
        return null;
    }
    private static String join(String a, String b) { return a == null ? b : b == null ? a : a + " " + b; }
    private static String mediaType(String s) {
        if (s == null) return "application/octet-stream";
        int separator = s.indexOf(';');
        String type = (separator < 0 ? s : s.substring(0, separator)).trim();
        return type.matches("[a-zA-Z0-9!#$&^_.+*-]{1,100}/[a-zA-Z0-9!#$&^_.+*-]{1,100}")
                ? type.toLowerCase(Locale.ROOT) : "application/octet-stream";
    }
    private static Long parseId(String s) {
        if (s == null || !s.matches("[0-9]{1,19}")) return null;
        try { return Long.valueOf(s); }
        catch (NumberFormatException e) { return null; }
    }
    private static void require(boolean ok, String message) throws IOException {
        if (!ok) throw new BackupException(message);
    }
    private static String hex(byte[] bytes) {
        StringBuilder hex = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            hex.append(Character.forDigit((b >>> 4) & 15, 16));
            hex.append(Character.forDigit(b & 15, 16));
        }
        return hex.toString();
    }
}
