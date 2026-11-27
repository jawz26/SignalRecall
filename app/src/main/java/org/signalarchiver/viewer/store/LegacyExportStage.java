package org.signalarchiver.viewer.store;

import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteStatement;
import com.example.signalarchivereader.backup.LegacyLayoutReader;
import com.example.signalarchivereader.backup.LegacyLayoutReader.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.*;
import java.util.function.BooleanSupplier;

/** Holds authenticated legacy export candidates on disk until their source can be verified. */
final class LegacyExportStage implements ExportSink, MessageSink, AutoCloseable {
    private static final String ROWS = "legacy_export_stage_rows_v1";
    private static final String OCCURRENCES = "legacy_export_stage_occurrences_v1";
    private static final long EXPIRATION_CUTOFF_MS = 24L * 60 * 60 * 1000;
    private static final int MAX_TEXT_BYTES = 256 * 1024;
    private static final long MAX_STAGED_BYTES = 1L << 30;

    private final SQLiteDatabase db;
    private final VaultCrypto crypto;
    private final BooleanSupplier cancelled;
    private final boolean endpointsOnly;
    private final long snapshotTime = System.currentTimeMillis();
    private final SQLiteStatement index, seen, add;
    private final EnumMap<ExportOmission, Integer> omissions = new EnumMap<>(ExportOmission.class);
    private final EnumMap<CallExportIssue, Integer> callIssues = new EnumMap<>(CallExportIssue.class);
    private final EnumMap<QuoteExportIssue, Integer> quoteIssues = new EnumMap<>(QuoteExportIssue.class);
    private final Map<Long, Integer> messageTypes = new TreeMap<>(Long::compareUnsigned);
    private final EnumMap<MessageDetailIssue, Integer> messageDetails = new EnumMap<>(MessageDetailIssue.class);
    private int otherMessageTypes;
    private ExportCatalog catalog;
    private final String attempt = UUID.randomUUID().toString();
    private long ordinal, seenRows, stagedBytes;

    LegacyExportStage(SQLiteDatabase db, VaultCrypto crypto, BooleanSupplier cancelled) {
        this(db, crypto, cancelled, false);
    }

    LegacyExportStage(SQLiteDatabase db, VaultCrypto crypto, BooleanSupplier cancelled, boolean endpointsOnly) {
        if (!db.inTransaction()) throw new IllegalStateException("Legacy export staging requires a transaction");
        this.db = db;
        this.crypto = crypto;
        this.cancelled = cancelled;
        this.endpointsOnly = endpointsOnly;
        db.execSQL("CREATE TABLE " + ROWS
                + "(record TEXT PRIMARY KEY, ordinal INTEGER UNIQUE, payload BLOB, seen INTEGER NOT NULL DEFAULT 0, selected INTEGER NOT NULL DEFAULT 0, chat_update INTEGER NOT NULL DEFAULT 0)");
        db.execSQL("CREATE TABLE " + OCCURRENCES + "(token TEXT PRIMARY KEY) WITHOUT ROWID");
        index = db.compileStatement("UPDATE " + ROWS + " SET seen=1 WHERE record=? AND seen=0");
        seen = db.compileStatement("INSERT INTO " + ROWS + "(record,seen) VALUES(?,1)");
        add = db.compileStatement("INSERT INTO " + ROWS + "(record,ordinal,payload,chat_update) VALUES(?,?,?,?)");
    }

    @Override public void accept(Message row) throws IOException {
        if (++seenRows > com.example.signalarchivereader.backup.LegacyLayoutReader.MAX_PAGED_MESSAGES) {
            throw new IOException("Legacy export staging row limit exceeded");
        }
        String key = token(row.key());
        index.bindString(1, key);
        if (index.executeUpdateDelete() == 1) return;
        seen.bindString(1, key);
        try { seen.executeInsert(); }
        catch (android.database.sqlite.SQLiteConstraintException duplicate) {
            throw new IOException("Duplicate source message", duplicate);
        }
    }

    @Override public boolean contains(String key) throws IOException {
        try (var rows = db.rawQuery("SELECT 1 FROM " + ROWS + " WHERE record=? AND seen=1", new String[]{token(key)})) {
            return rows.moveToFirst();
        }
    }

    @Override public void add(ExportRow row) throws IOException {
        var timer = row.timer();
        if (timer != null && timer.startMs() != null
                && (timer.durationMs() <= EXPIRATION_CUTOFF_MS
                    || timer.startMs() + timer.durationMs() < snapshotTime + EXPIRATION_CUTOFF_MS)) {
            omit(ExportOmission.DETAILS);
            messageDetailIssue(MessageDetailIssue.TIMER_EXPIRY_POLICY);
            return;
        }
        long number = ++ordinal;
        if (number > com.example.signalarchivereader.backup.LegacyLayoutReader.MAX_PAGED_MESSAGES) {
            throw new IOException("Legacy export staging row limit exceeded");
        }
        byte[] clear = encode(row, endpointsOnly);
        try {
            stagedBytes += clear.length;
            if (stagedBytes > MAX_STAGED_BYTES) throw new IOException("Legacy export staging byte limit exceeded");
            String key = token(row.message().key());
            add.bindString(1, key);
            add.bindLong(2, number);
            add.bindBlob(3, crypto.encrypt(domain(number, key), clear));
            add.bindLong(4, row.timerChangeMs() != null || LegacyLayoutReader.simpleNotice(row.message().type()) != null
                    ? 1 : 0);
            add.executeInsert();
        } catch (GeneralSecurityException failure) {
            throw new IOException("Could not seal legacy export candidate", failure);
        } finally { Arrays.fill(clear, (byte) 0); }
    }

    @Override public void omit(ExportOmission reason) { omissions.merge(reason, 1, Integer::sum); }

    @Override public void omitCall(CallExportIssue issue) {
        omit(ExportOmission.CALLS);
        callIssues.merge(issue, 1, Integer::sum);
    }

    @Override public void quoteIssue(QuoteExportIssue issue) {
        quoteIssues.merge(issue, 1, Integer::sum);
    }

    @Override public void messageTypeIssue(long type) {
        if (messageTypes.size() < 256 || messageTypes.containsKey(type)) {
            messageTypes.merge(type, 1, Integer::sum);
        } else {
            otherMessageTypes++;
        }
    }

    @Override public void messageDetailIssue(MessageDetailIssue issue) {
        messageDetails.merge(issue, 1, Integer::sum);
    }

    void appendMessageDiagnostic(StringBuilder report) {
        if (!messageTypes.isEmpty()) {
            report.append("\n\nSkipped message rows by legacy type mask");
            messageTypes.forEach((type, count) -> report.append("\n0x")
                    .append(Long.toUnsignedString(type, 16)).append(": ").append(count));
            if (otherMessageTypes > 0) report.append("\nOther type masks: ").append(otherMessageTypes);
        }
        if (!messageDetails.isEmpty()) {
            report.append("\n\nSkipped message rows by detail (causes can overlap)");
            messageDetails.forEach((issue, count) -> report.append('\n').append(issue.label).append(": ").append(count));
        }
    }

    void appendQuoteDiagnostic(StringBuilder report) {
        if (quoteIssues.isEmpty()) return;
        report.append("\n\nQuote checks during this scan (counts can overlap)");
        quoteIssues.forEach((issue, count) -> report.append('\n').append(issue.label).append(": ").append(count));
    }
    void appendCallDiagnostic(StringBuilder report) {
        if (callIssues.isEmpty()) return;
        report.append("\n\nSkipped call records by reason");
        callIssues.forEach((issue, count) -> report.append('\n').append(issue.label).append(": ").append(count));
    }

    @Override public void catalog(ExportCatalog catalog) { this.catalog = catalog; }

    boolean capture(Source source, VaultModernFrames.Writer writer) throws IOException, GeneralSecurityException {
        if (endpointsOnly) throw new IllegalStateException("Participant scan cannot publish frames");
        requireCatalog();
        var strict = source.exportHistory();
        if (strict != null && (catalog.publicOwner() == null || catalog.publicOwner().equals(strict.self()))) {
            return LegacyExportFrames.capture(source, writer, cancelled);
        }

        var owner = owner();
        UUID self = owner.aci();
        if (self == null) return false;
        var chats = new LinkedHashMap<Long, ExportChat>();
        var contacts = new HashMap<Long, ExportContact>();
        var selfThreads = new HashMap<Long, Long>();
        var extras = new LegacyAuxiliaryFrames(catalog, self, this::omit);
        var revisions = new LegacyRevisionFrames(catalog.revisions(), this::omit);
        long[] firstSelfThread = {0};
        var media = new HashSet<String>();
        for (Media slot : source.media()) media.add(slot.parent());
        for (MediaSlot slot : source.mediaSlots()) media.add(slot.parent());
        var regularMedia = new HashSet<String>();
        if (source.mediaSlots().isEmpty()) {
            regularMedia.addAll(media);
        } else {
            for (MediaSlot slot : source.mediaSlots()) {
                if (!slot.quoted()) regularMedia.add(slot.parent());
            }
        }

        try (var reserve = db.compileStatement("INSERT OR IGNORE INTO " + OCCURRENCES + "(token) VALUES(?)");
             var keep = db.compileStatement("UPDATE " + ROWS + " SET selected=1 WHERE ordinal=?")) {
            scan(false, (number, row) -> {
                var message = row.message();
                long peer = peer(message.thread());
                String groupId = catalog.groups().get(peer);
                ExportGroup group = groupId == null ? null : catalog.exportGroups().get(groupId);
                if (groupId != null && group == null) { omit(ExportOmission.GROUP); return; }
                if (participantIssue(row, owner, peer, group != null) != null) {
                    omit(ExportOmission.IDENTITY);
                    return;
                }
                if (row.viewOnce() && (group != null || isSelf(peer, self)
                        || catalog.quotedMedia().contains(message.key()))) {
                    omit(ExportOmission.DETAILS);
                    messageDetailIssue(MessageDetailIssue.VIEW_ONCE);
                    return;
                }
                if (revisions.takePrevious(row, media.contains(message.key()))) return;
                if (message.body() == null && !row.remoteDeleted() && !row.viewOnce() && !regularMedia.contains(message.key())) {
                    if (catalog.quotedMedia().contains(message.key())) {
                        omit(ExportOmission.QUOTED_MEDIA);
                        quoteIssue(QuoteExportIssue.PARENT_HAS_NO_CONTENT);
                    } else {
                        omit(ExportOmission.DETAILS);
                        messageDetailIssue(MessageDetailIssue.EMPTY);
                    }
                    return;
                }
                long thread = message.thread();
                if (group == null && isSelf(peer, self)) {
                    if (firstSelfThread[0] == 0) firstSelfThread[0] = thread;
                    selfThreads.put(thread, firstSelfThread[0]);
                    thread = firstSelfThread[0];
                }
                reserve.bindString(1, occurrence(thread, row.from(), message.sent(), self));
                if (reserve.executeInsert() == -1) { omit(ExportOmission.DUPLICATE); return; }
                keep.bindLong(1, number);
                if (keep.executeUpdateDelete() != 1) throw new IOException("Legacy export staging changed");

                chats.putIfAbsent(thread, new ExportChat(thread, peer, source.threadNames().get(thread), group));
                addContact(row.from(), self, contacts);
                if (group == null) addContact(peer, self, contacts);
                if (row.quote() != null) addContact(row.quote().author(), self, contacts);
                extras.select(row, group != null, peer, id -> addContact(id, self, contacts));
                revisions.retainCurrent(row);
            });

            // Notices use a separate occurrence key. They cannot replace a message or resolve a reply target.
            scan(" AND chat_update=1", (number, row) -> {
                var message = row.message();
                long peer = peer(message.thread());
                long author = noticeAuthor(row, owner, peer);
                if (author == 0 || media.contains(message.key()) || catalog.quotedMedia().contains(message.key())
                        || hasOccurrence(message.thread(), author, message.sent(), self)) {
                    omitChatUpdate(message.type());
                    return;
                }
                var simple = LegacyLayoutReader.simpleNotice(message.type());
                String update = simple == null ? "timer" : simple.name();
                reserve.bindString(1, update + ":" + occurrence(message.thread(), author, message.sent(), self));
                if (reserve.executeInsert() == -1) {
                    omitChatUpdate(message.type());
                    return;
                }
                keep.bindLong(1, number);
                if (keep.executeUpdateDelete() != 1) throw new IOException("Legacy export staging changed");
                chats.putIfAbsent(message.thread(), new ExportChat(message.thread(), peer,
                        source.threadNames().get(message.thread()), null));
                addContact(author, self, contacts);
                addContact(peer, self, contacts);
            });
        }
        revisions.validate();
        for (var chain : revisions.allPrevious()) {
            for (var row : chain) {
                if (row.quote() != null) addContact(row.quote().author(), self, contacts);
                extras.select(row, catalog.groups().containsKey(peer(row.message().thread())), peer(row.message().thread()),
                        id -> addContact(id, self, contacts));
            }
        }
        extras.countUnselected();
        var exportedCalls = new ArrayList<ExportCall>();
        var callIds = new HashSet<List<Long>>();
        for (var link : catalog.calls()) {
            var call = link.call();
            var group = call.group();
            String groupId = catalog.groups().get(call.peer());
            var groupSnapshot = groupId == null ? null : catalog.exportGroups().get(groupId);
            boolean hasPeer = group == null ? groupId == null && !isSelf(call.peer(), self)
                    && catalog.hasContact(call.peer()) : groupSnapshot != null;
            if (!hasPeer) {
                omitCall(CallExportIssue.UNVERIFIED_PEER);
                continue;
            }
            if (!callIds.add(List.of(link.thread(), call.id()))) {
                omitCall(CallExportIssue.DUPLICATE);
                continue;
            }
            if (group == null) {
                addContact(call.peer(), self, contacts);
            } else {
                addContact(group.author(), self, contacts);
                if (group.ringer() != null) addContact(group.ringer(), self, contacts);
                if (group.starter() != null) addContact(group.starter(), self, contacts);
                var resolved = new ExportGroupCall(groupEndpoint(group.author(), self),
                        groupEndpoint(group.ringer(), self), groupEndpoint(group.starter(), self), group.ended());
                call = new ExportCall(call.id(), call.peer(), call.time(), call.sent(), call.received(),
                        call.type(), call.direction(), call.state(), call.read(), resolved);
            }
            chats.putIfAbsent(link.thread(), new ExportChat(link.thread(), call.peer(),
                    source.threadNames().get(link.thread()), groupSnapshot));
            exportedCalls.add(call);
        }        if (chats.isEmpty()) return false;
        byte[] binding = catalog.bind(self);
        try {
            var history = new ExportHistory(self, List.copyOf(chats.values()), List.of(), List.copyOf(exportedCalls), contacts, binding);
            return LegacyExportFrames.capture(source, history, writer,
                    visit -> scan(true, (number, row) -> {
                        var previous = new ArrayList<ExportMessage>();
                        for (var revision : revisions.previous(row.message().key())) {
                            previous.add(exportMessage(revision, self, contacts, selfThreads));
                        }
                        visit.accept(exportMessage(row, self, contacts, selfThreads), previous);
                    }), extras, () -> Map.copyOf(omissions), snapshotTime, cancelled);
        } finally {
            if (binding != null) Arrays.fill(binding, (byte) 0);
        }
    }

    private Long groupEndpoint(Long recipient, UUID self) {
        // Source recipient IDs are positive. The writer accepts zero only for a verified owner.
        return recipient != null && isSelf(recipient, self) ? Long.valueOf(0) : recipient;
    }

    private long noticeAuthor(ExportRow row, Owner owner, long peer) {
        UUID self = owner.aci();
        if (!catalog.hasContact(peer) || isSelf(peer, self)) return 0;
        var notice = LegacyLayoutReader.simpleNotice(row.message().type());
        if (notice == null) return participantIssue(row, owner, peer, false) == null ? row.from() : 0;
        return switch (notice) {
            case IDENTITY_UPDATE -> row.from() == peer && (row.to() == peer || isSelf(row.to(), self)) ? peer : 0;
            case IDENTITY_DEFAULT, IDENTITY_VERIFIED ->
                    row.to() == peer && (row.from() == peer || isSelf(row.from(), self)) ? peer : 0;
            case MESSAGE_REQUEST_ACCEPTED -> isSelf(row.from(), self) && row.to() == peer ? row.from() : 0;
        };
    }

    private void omitChatUpdate(long type) {
        omit(ExportOmission.TYPE);
        messageTypeIssue(type);
    }

    private ExportMessage exportMessage(ExportRow row, UUID self, Map<Long, ExportContact> contacts,
                                        Map<Long, Long> selfThreads) throws IOException {
        var quote = row.quote();
        var value = row.message();
        long thread = selfThreads.getOrDefault(value.thread(), value.thread());
        boolean quotedMedia = catalog.quotedMedia().contains(value.key());
        if (quote != null) {
            boolean unknownAuthor = !isSelf(quote.author(), self) && !contacts.containsKey(quote.author());
            if (unknownAuthor || (quote.body() == null && !quotedMedia)) {
                quote = null;
                omit(ExportOmission.QUOTE);
                quoteIssue(unknownAuthor ? QuoteExportIssue.UNVERIFIED_AUTHOR : QuoteExportIssue.EMPTY_QUOTE);
            } else if (!quote.missing() && !hasOccurrence(thread, quote.author(), quote.sent(), self)) {
                quote = new ExportQuote(quote.sent(), quote.author(), quote.body(), true);
            }
        }
        if (quote == null && quotedMedia) {
            omit(ExportOmission.QUOTED_MEDIA);
            quoteIssue(QuoteExportIssue.NO_EXPORTABLE_QUOTE);
        }
        if (thread != value.thread()) {
            value = new Message(value.key(), thread, value.sent(), value.received(),
                    value.type(), value.sender(), value.body());
        }
        var notice = LegacyLayoutReader.simpleNotice(value.type());
        long author = notice == LegacyLayoutReader.SimpleNotice.IDENTITY_DEFAULT
                || notice == LegacyLayoutReader.SimpleNotice.IDENTITY_VERIFIED ? row.to() : row.from();
        return new ExportMessage(value, author, row.outgoing(), row.remoteDeleted(), quote, row.timerChangeMs(),
                row.viewOnce(), row.ranges(), row.timer());
    }

    private void requireCatalog() throws IOException {
        if (catalog == null) throw new IOException("Missing verified legacy catalog");
        if (catalog.publicOwnerConflict()) {
            throw new ArchiveExportException(ArchiveExportException.Reason.UNVERIFIED_ACCOUNT,
                    "The backup contains conflicting Signal owner records. Export stopped before writing.");
        }
    }

    String describeParticipantOmissions(Source source, int savedCount) throws IOException {
        requireCatalog();
        var strict = source.exportHistory();
        if (strict != null && (catalog.publicOwner() == null || catalog.publicOwner().equals(strict.self()))) {
            return participantReport(savedCount, 0).toString();
        }
        var owner = owner();
        if (owner.aci() == null) throw new ArchiveExportException(ArchiveExportException.Reason.UNVERIFIED_ACCOUNT);
        var counts = new EnumMap<ParticipantIssue, Integer>(ParticipantIssue.class);
        var directDestinations = new EnumMap<DestinationIssue, Integer>(DestinationIssue.class);
        var groupDestinations = new EnumMap<DestinationIssue, Integer>(DestinationIssue.class);
        int[] differentSender = {0};
        var ownerPhones = new HashSet<Long>();
        catalog.observedPhones().forEach((id, phone) -> {
            if (isSelf(id, owner.aci())) ownerPhones.add(phone);
        });
        scan(false, (number, row) -> {
            long peer = peer(row.message().thread());
            String group = catalog.groups().get(peer);
            if (group != null && !catalog.exportGroups().containsKey(group)) return;
            var issue = participantIssue(row, owner, peer, group != null);
            if (issue != null) counts.merge(issue, 1, Integer::sum);
            if (issue == ParticipantIssue.INCOMING_RECIPIENT) {
                var destinations = group == null ? directDestinations : groupDestinations;
                destinations.merge(destinationIssue(row.to(), ownerPhones), 1, Integer::sum);
                if (group == null && row.from() != peer) differentSender[0]++;
            }
        });
        int total = counts.values().stream().mapToInt(Integer::intValue).sum();
        var report = participantReport(savedCount, total);
        counts.forEach((issue, count) -> report.append('\n').append(issue.label).append(": ").append(count));
        if (counts.containsKey(ParticipantIssue.INCOMING_RECIPIENT)) {
            report.append("\nIncoming destination breakdown");
            appendDestinationCounts(report, "Direct chat destinations", directDestinations);
            if (differentSender[0] != 0) {
                report.append("\n  Direct sender differs from chat recipient (included above): ")
                        .append(differentSender[0]);
            }
            appendDestinationCounts(report, "Group chat destinations", groupDestinations);
        }
        return report.toString();
    }

    private static StringBuilder participantReport(int savedCount, int scanCount) {
        var report = new StringBuilder("Participant omission diagnostic");
        if (savedCount == scanCount) return report.append("\nMessages omitted: ").append(scanCount);
        return report.append("\nSaved archive participant omissions: ").append(savedCount)
                .append("\nParticipant omissions in this scan: ").append(scanCount);
    }

    private enum DestinationIssue {
        MISSING("Recipient row missing"),
        GROUP("Destination is a group"),
        OTHER_ACI("Different account ID"),
        OWNER_PHONE("No account ID, phone matches an owner record"),
        OTHER_PHONE("No account ID, no phone match to an owner record"),
        NO_IDENTITY("No usable account ID or phone");

        private final String label;

        DestinationIssue(String label) { this.label = label; }
    }

    private DestinationIssue destinationIssue(long recipient, Set<Long> ownerPhones) {
        if (!catalog.recipientIds().contains(recipient)) return DestinationIssue.MISSING;
        if (catalog.groups().containsKey(recipient)) return DestinationIssue.GROUP;
        if (catalog.acis().containsKey(recipient)) return DestinationIssue.OTHER_ACI;
        Long phone = catalog.observedPhones().get(recipient);
        if (phone == null) return DestinationIssue.NO_IDENTITY;
        return ownerPhones.contains(phone) ? DestinationIssue.OWNER_PHONE : DestinationIssue.OTHER_PHONE;
    }

    private static void appendDestinationCounts(StringBuilder report, String label,
                                                EnumMap<DestinationIssue, Integer> counts) {
        report.append('\n').append(label).append(": ")
                .append(counts.values().stream().mapToInt(Integer::intValue).sum());
        counts.forEach((issue, count) -> report.append("\n  ").append(issue.label).append(": ").append(count));
    }

    private enum ParticipantIssue {
        MISSING_CHAT("Missing chat recipient"),
        OUTGOING_OWNER("Outgoing sender differs from archive owner"),
        OUTGOING_RECIPIENT("Outgoing recipient differs from chat recipient"),
        INCOMING_SELF("Incoming message has the archive owner as sender"),
        INCOMING_RECIPIENT("Incoming recipient differs from archive owner or group"),
        INCOMING_SENDER("Incoming sender differs from direct chat recipient"),
        GROUP_OWNER("Group destination does not identify the archive owner"),
        MIGRATED_OWNER("Migrated incoming message has an ambiguous archive owner"),
        UNKNOWN_SENDER("Sender has no usable account ID or phone number"),
        UNKNOWN_CHAT("Chat recipient has no usable account ID or phone number");

        private final String label;

        ParticipantIssue(String label) { this.label = label; }
    }

    private ParticipantIssue participantIssue(ExportRow row, Owner owner, long peer, boolean group) {
        var self = owner.aci();
        if (peer == 0) return ParticipantIssue.MISSING_CHAT;
        if (!matches(row, self, peer, group)) {
            if (row.outgoing()) return isSelf(row.from(), self)
                    ? ParticipantIssue.OUTGOING_RECIPIENT : ParticipantIssue.OUTGOING_OWNER;
            if (isSelf(row.from(), self)) return ParticipantIssue.INCOMING_SELF;
            if (group || !(isSelf(row.to(), self) || migratedInbox(row))) return ParticipantIssue.INCOMING_RECIPIENT;
            return ParticipantIssue.INCOMING_SENDER;
        }
        if (migratedInbox(row) && owner.otherCandidates()) return ParticipantIssue.MIGRATED_OWNER;
        if (group && !row.outgoing() && row.to() == peer && owner.otherCandidates()) {
            return ParticipantIssue.GROUP_OWNER;
        }
        if (!isSelf(row.from(), self) && !catalog.hasContact(row.from())) return ParticipantIssue.UNKNOWN_SENDER;
        if (!group && !isSelf(peer, self) && !catalog.hasContact(peer)) return ParticipantIssue.UNKNOWN_CHAT;
        return null;
    }

    private record Owner(UUID aci, boolean otherCandidates) {}

    private Owner owner() throws IOException {
        var candidates = new HashSet<UUID>();
        scan(false, (number, row) -> {
            long peer = peer(row.message().thread());
            if (peer == 0) return;
            long candidate;
            if (row.outgoing() && row.to() == peer) candidate = row.from();
            else if (!row.outgoing() && !migratedInbox(row)
                    && row.from() == peer && !catalog.groups().containsKey(peer)) candidate = row.to();
            else return;
            UUID aci = catalog.acis().get(candidate);
            if (aci != null && !catalog.groups().containsKey(candidate)) candidates.add(aci);
        });
        UUID anchor = catalog.publicOwner();
        if (anchor != null) {
            candidates.remove(anchor);
            return new Owner(anchor, !candidates.isEmpty());
        }
        if (candidates.size() > 1) {
            throw new ArchiveExportException(ArchiveExportException.Reason.UNVERIFIED_ACCOUNT,
                    "The backup has " + candidates.size() + " possible Signal account IDs and lacks a unique owner match.");
        }
        return new Owner(candidates.isEmpty() ? null : candidates.iterator().next(), false);
    }

    private long peer(long thread) {
        try { return Long.parseLong(catalog.threads().get(thread)); }
        catch (NumberFormatException invalid) { return 0; }
    }

    private boolean matches(ExportRow row, UUID self, long peer, boolean group) {
        if (row.outgoing()) return isSelf(row.from(), self) && row.to() == peer;
        if (isSelf(row.from(), self)) return false;
        boolean localDestination = isSelf(row.to(), self) || migratedInbox(row);
        if (group) return localDestination || row.to() == peer;
        return localDestination && row.from() == peer;
    }

    private static boolean migratedInbox(ExportRow row) {
        // V188 copied the old sender ID into both recipient fields of incoming messages.
        return !row.outgoing() && row.from() == row.to();
    }

    private boolean isSelf(long id, UUID self) {
        return self.equals(catalog.acis().get(id)) && !catalog.groups().containsKey(id);
    }

    private void addContact(long id, UUID self, Map<Long, ExportContact> contacts) {
        if (isSelf(id, self) || !catalog.hasContact(id)) return;
        contacts.computeIfAbsent(id, key -> new ExportContact(catalog.acis().get(key), catalog.contacts().get(key),
                catalog.registrations().getOrDefault(key, ContactRegistration.UNKNOWN), catalog.phoneContacts().get(key)));
    }

    private boolean hasOccurrence(long thread, long from, long sent, UUID self) throws IOException {
        try (var rows = db.rawQuery("SELECT 1 FROM " + OCCURRENCES + " WHERE token=?",
                new String[]{occurrence(thread, from, sent, self)})) {
            return rows.moveToFirst();
        }
    }

    private String occurrence(long thread, long from, long sent, UUID self) throws IOException {
        String author = isSelf(from, self) ? "self" : Long.toString(from);
        return token("occurrence:" + thread + ":" + author + ":" + sent);
    }

    private String token(String key) throws IOException {
        try { return crypto.token(("legacy-export-stage:" + key).getBytes(StandardCharsets.US_ASCII)); }
        catch (GeneralSecurityException failure) { throw new IOException("Could not index legacy export candidate", failure); }
    }

    private String domain(long ordinal, String key) {
        return "legacy-export-stage:v1:" + attempt + ":" + ordinal + ":" + key;
    }

    @FunctionalInterface private interface Visitor {
        void accept(long number, ExportRow row) throws IOException;
    }

    private void scan(boolean selected, Visitor visitor) throws IOException {
        scan(selected ? " AND selected=1" : " AND chat_update=0", visitor);
    }

    private void scan(String selection, Visitor visitor) throws IOException {
        // Keyset pages keep SQL cursor state separate from the temporary changes made by visitors.
        long after = 0;
        while (true) {
            var numbers = new ArrayList<Long>(256);
            var batch = new ArrayList<byte[]>(256);
            var keys = new ArrayList<String>(256);
            try (Cursor rows = db.rawQuery("SELECT ordinal,payload,record FROM " + ROWS + " WHERE ordinal>?"
                    + selection + " ORDER BY ordinal LIMIT 256",
                    new String[]{Long.toString(after)})) {
                int bytes = 0;
                while (rows.moveToNext()) {
                    numbers.add(rows.getLong(0));
                    byte[] payload = rows.getBlob(1);
                    batch.add(payload);
                    keys.add(rows.getString(2));
                    bytes += payload.length;
                    if (bytes >= 1024 * 1024) break;
                }
            }
            if (numbers.isEmpty()) return;
            for (int i = 0; i < numbers.size(); i++) {
                OfflineSnapshot.check(cancelled);
                after = numbers.get(i);
                byte[] clear;
                String key = keys.get(i);
                try { clear = crypto.decrypt(domain(after, key), batch.get(i)); }
                catch (GeneralSecurityException failure) { throw new IOException("Could not authenticate export candidate", failure); }
                try {
                    ExportRow row = decode(clear);
                    if (!token(row.message().key()).equals(key)) throw new IOException("Mismatched legacy staging record");
                    visitor.accept(after, row);
                }
                finally { Arrays.fill(clear, (byte) 0); }
            }
        }
    }

    private static byte[] encode(ExportRow row, boolean endpointsOnly) throws IOException {
        var bytes = new ByteArrayOutputStream();
        try (var out = new DataOutputStream(bytes)) {
            Message msg = row.message();
            field(out, msg.key()); out.writeLong(msg.thread()); out.writeLong(msg.sent()); out.writeLong(msg.received());
            out.writeLong(msg.type());
            field(out, endpointsOnly ? null : msg.body());
            out.writeLong(row.from()); out.writeLong(row.to());
            out.writeBoolean(row.outgoing()); out.writeBoolean(row.remoteDeleted());
            out.writeBoolean(row.viewOnce());
            var timerChange = row.timerChangeMs();
            out.writeBoolean(timerChange != null);
            if (timerChange != null) out.writeLong(timerChange);
            var timer = row.timer();
            out.writeBoolean(timer != null);
            if (timer != null) {
                out.writeLong(timer.durationMs());
                out.writeLong(timer.startMs() == null ? 0 : timer.startMs());
                out.writeBoolean(timer.read());
            }
            ExportQuote quote = endpointsOnly ? null : row.quote();
            out.writeBoolean(quote != null);
            if (quote != null) {
                out.writeLong(quote.sent()); out.writeLong(quote.author()); field(out, quote.body());
                out.writeBoolean(quote.missing());
            }
            var ranges = endpointsOnly ? List.<ExportTextRange>of() : row.ranges();
            out.writeInt(ranges.size());
            for (var range : ranges) {
                if (!range.fits(msg.body())) throw new IOException("Invalid formatting range before staging");
                out.writeInt(range.start());
                out.writeInt(range.length());
                out.writeInt(range.style() == null ? -1 : range.style().ordinal());
                if (range.mention() != null) {
                    out.writeLong(range.mention().getMostSignificantBits());
                    out.writeLong(range.mention().getLeastSignificantBits());
                }
            }
        }
        return bytes.toByteArray();
    }

    private static ExportRow decode(byte[] clear) throws IOException {
        try (var in = new DataInputStream(new ByteArrayInputStream(clear))) {
            String key = field(in);
            long thread = in.readLong(), sent = in.readLong(), received = in.readLong(), type = in.readLong();
            String body = field(in);
            long from = in.readLong(), to = in.readLong();
            boolean outgoing = in.readBoolean(), deleted = in.readBoolean(), viewOnce = in.readBoolean();
            Long timerChange = in.readBoolean() ? in.readLong() : null;
            boolean validType = timerChange == null
                    ? type == (outgoing ? 0xa00017L : 0xa00014L)
                            || (!outgoing && !deleted && LegacyLayoutReader.simpleNotice(type) != null)
                    : timerChange >= 0 && !deleted && LegacyLayoutReader.isTimerChangeType(type, outgoing);
            if (key == null || key.isEmpty() || sent < 0 || received < 0 || from <= 0 || to <= 0 || !validType) {
                throw new IOException("Invalid legacy staging row");
            }
            var msg = new Message(key, thread, sent, received, type, from, body);
            ExportTimer timer = null;
            if (in.readBoolean()) {
                long duration = in.readLong(), start = in.readLong();
                boolean read = in.readBoolean();
                if (duration <= 0 || start < 0 || start > Long.MAX_VALUE - duration || (read && start == 0)
                        || outgoing || deleted || viewOnce || timerChange != null || LegacyLayoutReader.simpleNotice(type) != null) {
                    throw new IOException("Invalid staged message timer");
                }
                timer = new ExportTimer(duration, start == 0 ? null : start, read);
            }
            var quote = in.readBoolean() ? new ExportQuote(in.readLong(), in.readLong(), field(in), in.readBoolean()) : null;
            if (viewOnce && (deleted || quote != null || timerChange != null
                    || LegacyLayoutReader.simpleNotice(type) != null)) {
                throw new IOException("Unexpected view-once staging fields");
            }
            int rangeCount = in.readInt();
            if (rangeCount < 0 || rangeCount > 512 || (rangeCount > 0 && (body == null || viewOnce || deleted
                    || timerChange != null || LegacyLayoutReader.simpleNotice(type) != null))) {
                throw new IOException("Invalid staged formatting ranges");
            }
            var styles = ExportTextStyle.values();
            var ranges = new ArrayList<ExportTextRange>(rangeCount);
            for (int i = 0; i < rangeCount; i++) {
                int start = in.readInt(), length = in.readInt(), style = in.readInt();
                if (style < -1 || style >= styles.length) throw new IOException("Invalid staged formatting style");
                var mention = style == -1 ? new UUID(in.readLong(), in.readLong()) : null;
                var range = new ExportTextRange(start, length, style == -1 ? null : styles[style], mention);
                if (!range.fits(body)) throw new IOException("Invalid staged formatting range");
                ranges.add(range);
            }
            if (in.read() != -1) throw new IOException("Trailing legacy staging data");
            return new ExportRow(msg, from, to, outgoing, deleted, quote, timerChange, viewOnce, ranges, timer);
        }
    }

    private static void field(DataOutputStream out, String value) throws IOException {
        if (value != null && value.length() > MAX_TEXT_BYTES / 3) throw new IOException("Export staging text exceeds limit");
        byte[] bytes = value == null ? null : value.getBytes(StandardCharsets.UTF_8);
        if (bytes != null && bytes.length > MAX_TEXT_BYTES) throw new IOException("Export staging text exceeds limit");
        out.writeInt(bytes == null ? -1 : bytes.length);
        if (bytes != null) try { out.write(bytes); } finally { Arrays.fill(bytes, (byte) 0); }
    }

    private static String field(DataInputStream in) throws IOException {
        int size = in.readInt();
        if (size == -1) return null;
        if (size < 0 || size > MAX_TEXT_BYTES) throw new IOException("Invalid export staging text");
        byte[] bytes = new byte[size];
        try { in.readFully(bytes); return new String(bytes, StandardCharsets.UTF_8); }
        finally { Arrays.fill(bytes, (byte) 0); }
    }

    @Override public void close() {
        if (catalog != null && catalog.accountPool() != null) Arrays.fill(catalog.accountPool(), (byte) 0);
        add.close();
        seen.close();
        index.close();
        db.execSQL("DROP TABLE " + OCCURRENCES);
        db.execSQL("DROP TABLE " + ROWS);
    }
}
