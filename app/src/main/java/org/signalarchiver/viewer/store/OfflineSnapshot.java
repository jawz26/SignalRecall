package org.signalarchiver.viewer.store;

import com.example.signalarchivereader.backup.ModernSnapshotKeys;
import com.signalarchiver.publish.CandidateFile;
import com.signalarchiver.publish.TreeCandidate;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;
import java.util.function.BooleanSupplier;
import okio.ByteString;
import org.signal.archive.proto.AccountData;
import org.signal.archive.proto.BackupInfo;
import org.signal.archive.proto.Chat;
import org.signal.archive.proto.ChatItem;
import org.signal.archive.proto.Contact;
import org.signal.archive.proto.FilePointer;
import org.signal.archive.proto.Frame;
import org.signal.archive.proto.MessageAttachment;
import org.signal.archive.proto.Quote;
import org.signal.archive.proto.Recipient;
import org.signal.archive.proto.Self;
import org.signal.archive.proto.StandardMessage;
import org.signal.archive.proto.Text;
import org.signalarchiver.backup.ExportEvidence;
import org.signalarchiver.backup.LocalArchiveFiles;
import org.signalarchiver.backup.LocalMediaExport;

/** Serializes the supported 1:1 archive from committed vault records. */
final class OfflineSnapshot {
    private static final char[] ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz".toCharArray();
    private static final SecureRandom RANDOM = new SecureRandom();

    record ExportItem(VaultSourcePublisher.Row row, boolean outgoing) {}
    record WriterAnchor(long self, long peer, long chat, ByteString peerAci, String peerName,
                        ExportEvidence.ProfileKey profile, java.util.UUID verifiedOwner) {}
    interface RetainedFrames {
        void write(OutputStream main, Path shared, List<String> names)
                throws IOException, GeneralSecurityException;
    }

    private OfflineSnapshot() {}

    static char[] newRecoveryKey() {
        char[] value = new char[64];
        for (int i = 0; i < value.length; i++) value[i] = ALPHABET[RANDOM.nextInt(ALPHABET.length)];
        return value;
    }

    static TreeCandidate write(Path folder, char[] recoveryKey, ExportEvidence.Selected anchor,
                               List<ExportItem> rows, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        return write(folder, recoveryKey, new WriterAnchor(anchor.self().id(), anchor.contact().id(),
                anchor.chat().id(), anchor.contact().aci(), null, anchor.profileKey(), null), rows, cancelled);
    }

    static TreeCandidate write(Path folder, char[] recoveryKey, WriterAnchor anchor,
                               List<ExportItem> rows, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        if (rows.isEmpty() || rows.size() > 10_000) throw new IOException("Unsupported export size");
        long now = System.currentTimeMillis();
        byte[] backupId = anchor.verifiedOwner() == null ? randomBytes(16)
                : ModernSnapshotKeys.backupIdForOwner(recoveryKey, anchor.verifiedOwner());
        byte[] newProfile = anchor.profile() == null ? randomBytes(32) : null;
        try {
            return writeRetained(folder, recoveryKey, backupId, (out, shared, mediaNames) ->
                    writeFrames(out, now, anchor, newProfile, rows, shared, mediaNames, cancelled), cancelled);
        } finally {
            Arrays.fill(backupId, (byte) 0);
            if (newProfile != null) Arrays.fill(newProfile, (byte) 0);
        }
    }

    static TreeCandidate writeRetained(Path folder, char[] recoveryKey, byte[] backupId, RetainedFrames frames,
                                       BooleanSupplier cancelled) throws IOException, GeneralSecurityException {
        check(cancelled);
        SimpleDateFormat stamp = new SimpleDateFormat("'signal-backup-'yyyy-MM-dd-HH-mm-ss", Locale.ROOT);
        stamp.setTimeZone(TimeZone.getTimeZone("UTC"));
        Path snapshot = Files.createDirectory(folder.resolve(stamp.format(new Date())));
        Path shared = Files.createDirectory(folder.resolve("files"));
        List<String> mediaNames = new ArrayList<>();
        try (ModernSnapshotKeys.ExportContext keys = ModernSnapshotKeys.createExport(recoveryKey, backupId)) {
            Files.write(snapshot.resolve("metadata"), keys.metadata(), StandardOpenOption.CREATE_NEW);
            LocalBackupMain.write(snapshot.resolve("main"), keys,
                    out -> frames.write(out, shared, mediaNames));
        }
        Files.write(snapshot.resolve("files"), LocalArchiveFiles.encode(mediaNames), StandardOpenOption.CREATE_NEW);
        return describe(folder, cancelled);
    }

    private static byte[] randomBytes(int size) {
        byte[] value = new byte[size];
        RANDOM.nextBytes(value);
        return value;
    }

    static byte[] withMediaRootKey(byte[] encodedHeader) throws IOException {
        BackupInfo header = BackupInfo.ADAPTER.decode(encodedHeader);
        ByteString key = header.mediaRootBackupKey;
        if (key != null && key.size() == 32) return encodedHeader;
        if (key != null && key.size() != 0) {
            throw new IOException("Invalid media root backup key length");
        }
        byte[] generated = randomBytes(32);
        try {
            return header.newBuilder().mediaRootBackupKey(ByteString.of(generated)).build().encode();
        } finally {
            Arrays.fill(generated, (byte) 0);
        }
    }

    static Frame normalizeFrameForExport(Frame frame) throws IOException {
        ChatItem item = frame.chatItem;
        if (item != null) {
            ChatItem normalized = normalizeCallDirection(item);
            return normalized == item ? frame : frame.newBuilder().chatItem(normalized).build();
        }
        return withAccountDefaults(frame);
    }

    static ChatItem normalizeCallDirection(ChatItem item) throws IOException {
        var update = item.updateMessage;
        if (item.directionless != null || update == null
                || (update.individualCall == null && update.groupCall == null)) return item;
        if (item.outgoing != null && !item.outgoing.sendStatus.isEmpty()) {
            throw new IOException("Unsupported message delivery status on archived call");
        }
        // Signal encodes call direction in the call update, outside message delivery details.
        return item.newBuilder().incoming(null).outgoing(null)
                .directionless(new ChatItem.DirectionlessMessageDetails.Builder().build()).build();
    }

    private static Frame withAccountDefaults(Frame frame) {
        var account = frame.account;
        if (account == null || account.accountSettings != null) return frame;
        // This source does not represent account preferences.
        var settings = new AccountData.AccountSettings.Builder()
                .phoneNumberSharingMode(AccountData.PhoneNumberSharingMode.NOBODY)
                .defaultSentMediaQuality(AccountData.SentMediaQuality.STANDARD)
                .appTheme(AccountData.AppTheme.SYSTEM)
                .callsUseLessDataSetting(AccountData.CallsUseLessDataSetting.NEVER)
                .unreadBadgeType(AccountData.AccountSettings.UnreadBadgeType.UNREAD_MESSAGES)
                .build();
        return frame.newBuilder().account(account.newBuilder().accountSettings(settings).build()).build();
    }

    private static void writeFrames(OutputStream out, long now, WriterAnchor anchor, byte[] newProfile,
                                    List<ExportItem> rows, Path shared, List<String> mediaNames,
                                    BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        long self = anchor.self();
        long peer = anchor.peer();
        long chat = anchor.chat();
        var header = new BackupInfo.Builder().version(1).backupTimeMs(now).build();
        LocalBackupMain.frame(out, withMediaRootKey(header.encode()));
        append(out, new Frame.Builder().account(new AccountData.Builder()
                .profileKey(newProfile == null ? anchor.profile().bytes() : ByteString.of(newProfile)).build()));
        append(out, new Frame.Builder().recipient(new Recipient.Builder().id(self)
                .self(new Self.Builder().build()).build()));
        var contact = new Contact.Builder().aci(anchor.peerAci())
                .notRegistered(new Contact.NotRegistered.Builder().build());
        if (anchor.peerName() != null) contact.systemGivenName(anchor.peerName());
        append(out, new Frame.Builder().recipient(new Recipient.Builder().id(peer)
                .contact(contact.build()).build()));
        append(out, new Frame.Builder().chat(new Chat.Builder().id(chat).recipientId(peer).build()));

        long mediaBytes = 0;
        for (ExportItem item : rows) {
            check(cancelled);
            var row = item.row();
            var message = new StandardMessage.Builder();
            if (row.body() != null) message.text(new Text.Builder().body(row.body()).build());
            byte[] attachment = row.attachment();
            if (attachment != null) {
                try {
                    mediaBytes += attachment.length;
                    if (mediaBytes > (8L << 20)) throw new IOException("Export exceeds the media limit");
                    message.attachments(List.of(attachment(shared, mediaNames, row.attachmentMime(),
                            new ByteArrayInputStream(attachment), attachment.length, cancelled)));
                } finally {
                    Arrays.fill(attachment, (byte) 0);
                }
            }
            var wire = new ChatItem.Builder().chatId(chat).authorId(item.outgoing() ? self : peer)
                    .dateSent(row.sentMillis()).standardMessage(message.build());
            if (item.outgoing()) {
                wire.outgoing(new ChatItem.OutgoingMessageDetails.Builder().dateReceived(row.receivedMillis()).build());
            } else {
                wire.incoming(new ChatItem.IncomingMessageDetails.Builder().dateReceived(row.receivedMillis()).build());
            }
            append(out, new Frame.Builder().chatItem(wire.build()));
        }
    }

    private static MessageAttachment attachment(Path shared, List<String> names, String mime, InputStream source,
                                                int length, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        var locator = archiveAttachment(shared, names, source, length, null, cancelled);
        return new MessageAttachment.Builder().wasDownloaded(true).pointer(new FilePointer.Builder()
                .contentType(mime).locatorInfo(locator).build()).build();
    }

    // Signal represents an unavailable attachment with an empty locator.
    private static final FilePointer.LocatorInfo UNAVAILABLE_LOCATOR = new FilePointer.LocatorInfo.Builder().build();

    static boolean unavailable(FilePointer pointer) {
        return pointer != null && UNAVAILABLE_LOCATOR.equals(pointer.locatorInfo);
    }

    static Frame rewriteRetainedFrame(Frame frame, String source, long ordinal, VaultStreamMedia media,
                                      Path shared, List<String> names, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        var item = frame.chatItem;
        if (item == null || item.standardMessage == null) return frame;
        var original = item.standardMessage;
        var quote = original.quote;
        long quoteMedia = quote == null ? 0 : quote.attachments.stream()
                .filter(part -> part.thumbnail != null && !unavailable(part.thumbnail.pointer)).count();
        if (original.attachments.isEmpty() && original.longText == null && quoteMedia == 0) return frame;
        long locallyAvailable = original.attachments.stream().filter(part -> !unavailable(part.pointer)).count() + quoteMedia;
        if (original.longText != null) locallyAvailable++;
        var record = media.findBySource(source, "modern:" + ordinal);
        if (record.items().size() != locallyAvailable) throw new IOException("Archived media count differs");
        var replacement = new ArrayList<MessageAttachment>(original.attachments.size());
        int index = 0;
        for (var part : original.attachments) {
            if (unavailable(part.pointer)) {
                replacement.add(part);
                continue;
            }
            var pointer = copyPointer(part.pointer, media, record, index++, shared, names, cancelled);
            replacement.add(part.newBuilder().pointer(pointer).build());
        }
        var standard = original.newBuilder().attachments(replacement);
        if (original.longText != null) {
            standard.longText(copyPointer(original.longText, media, record, index++, shared, names, cancelled));
        }
        if (quoteMedia > 0) {
            var attachments = new ArrayList<Quote.QuotedAttachment>();
            for (var part : quote.attachments) {
                var thumbnail = part.thumbnail;
                if (thumbnail != null && !unavailable(thumbnail.pointer)) {
                    var pointer = copyPointer(thumbnail.pointer, media, record, index++, shared, names, cancelled);
                    part = part.newBuilder().thumbnail(thumbnail.newBuilder().pointer(pointer).build()).build();
                }
                attachments.add(part);
            }
            standard.quote(quote.newBuilder().attachments(attachments).build());
        }
        return frame.newBuilder().chatItem(item.newBuilder().standardMessage(standard.build()).build()).build();
    }

    static Frame attachLegacyMedia(Frame frame, VaultStreamMedia.Record record, VaultStreamMedia media,
                                   Path shared, List<String> names, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        var item = frame.chatItem;
        if (item == null || item.standardMessage == null) {
            if (record.items().isEmpty()) return frame;
            throw new IOException("Invalid legacy message frame");
        }
        var slots = item.standardMessage.attachments;
        if (slots.isEmpty() && record.items().isEmpty()) return frame;
        var attachments = new ArrayList<MessageAttachment>(Math.max(slots.size(), record.items().size()));
        if (slots.isEmpty()) {
            for (var part : record.items()) attachments.add(copyLegacyPart(record, part, media, shared, names, cancelled));
        } else {
            long planned = slots.stream().filter(slot -> slot.wasDownloaded && slot.pointer == null).count();
            if (planned != record.items().size()) throw new IOException("Archived legacy media count differs");
            int index = 0;
            for (var slot : slots) {
                if (slot.wasDownloaded && slot.pointer == null) {
                    attachments.add(copyLegacyPart(record, record.items().get(index++), media, shared, names, cancelled));
                } else if (!slot.wasDownloaded && unavailable(slot.pointer)) {
                    attachments.add(slot);
                } else {
                    throw new IOException("Invalid archived legacy media slot");
                }
            }
        }
        var reshaped = item.standardMessage.newBuilder().attachments(attachments).build();
        return frame.newBuilder().chatItem(item.newBuilder().standardMessage(reshaped).build()).build();
    }

    static Frame attachLegacyQuoteThumbnails(Frame frame, VaultStreamMedia.Record record, VaultStreamMedia media,
                                             Path shared, List<String> names, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        var item = frame.chatItem;
        var standard = item == null ? null : item.standardMessage;
        var quote = standard == null ? null : standard.quote;
        if (quote == null) {
            if (!record.items().isEmpty()) throw new IOException("Unbound quote thumbnails");
            return frame;
        }
        var attachments = new ArrayList<Quote.QuotedAttachment>();
        int index = 0;
        for (var part : quote.attachments) {
            if (part.thumbnail != null) {
                if (!part.thumbnail.wasDownloaded || part.thumbnail.pointer != null || index == record.items().size()) {
                    throw new IOException("Invalid archived quote thumbnail slot");
                }
                var thumbnail = copyLegacyPart(record, record.items().get(index++), media, shared, names, cancelled);
                part = part.newBuilder().thumbnail(thumbnail).build();
            }
            attachments.add(part);
        }
        if (index != record.items().size()) throw new IOException("Unbound quote thumbnails");
        var reshaped = standard.newBuilder().quote(quote.newBuilder().attachments(attachments).build()).build();
        return frame.newBuilder().chatItem(item.newBuilder().standardMessage(reshaped).build()).build();
    }

    private static MessageAttachment copyLegacyPart(VaultStreamMedia.Record record, VaultStreamMedia.Item part,
                                                     VaultStreamMedia media, Path shared, List<String> names,
                                                     BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        try (InputStream input = media.openStream(record, part)) {
            var hash = part.sha256() == null ? null : ByteString.decodeHex(part.sha256());
            var locator = archiveAttachment(shared, names, input, Math.toIntExact(part.size()), hash, cancelled);
            var pointer = new FilePointer.Builder().fileName(part.name()).contentType(part.mime())
                    .locatorInfo(locator).build();
            return new MessageAttachment.Builder().wasDownloaded(true).pointer(pointer).build();
        }
    }

    private static FilePointer copyPointer(FilePointer original, VaultStreamMedia media, VaultStreamMedia.Record record,
                                           int index, Path shared, List<String> names, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        var item = record.items().get(index);
        if (original == null || original.locatorInfo == null || original.locatorInfo.plaintextHash == null
                || item.size() > Integer.MAX_VALUE || item.size() != Integer.toUnsignedLong(original.locatorInfo.size)) {
            throw new IOException("Archived media locator differs");
        }
        try (var input = media.openStream(record, item)) {
            var locator = archiveAttachment(shared, names, input, (int) item.size(),
                    original.locatorInfo.plaintextHash, cancelled);
            return original.newBuilder().locatorInfo(locator).incrementalMac(null)
                    .incrementalMacChunkSize(null).build();
        }
    }

    private static FilePointer.LocatorInfo archiveAttachment(Path shared, List<String> names, InputStream source,
                                                int length, ByteString expected, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        Path staging = Files.createTempFile(shared, ".media-", ".tmp");
        try {
            String name;
            String shard;
            FilePointer.LocatorInfo locator;
            try (var out = Files.newOutputStream(staging);
                 var media = LocalMediaExport.write(source, length, out, cancelled)) {
                name = media.mediaName();
                shard = media.shard();
                byte[] key = media.localKey();
                byte[] digest = media.plaintextDigest();
                byte[] pointerKey = randomBytes(64);
                try {
                    if (expected != null && !expected.equals(ByteString.of(digest))) {
                        throw new IOException("Archived media digest differs");
                    }
                    locator = new FilePointer.LocatorInfo.Builder().localKey(ByteString.of(key))
                            .key(ByteString.of(pointerKey)).size(length).plaintextHash(ByteString.of(digest)).build();
                } finally {
                    Arrays.fill(key, (byte) 0);
                    Arrays.fill(digest, (byte) 0);
                    Arrays.fill(pointerKey, (byte) 0);
                }
            }
            check(cancelled);
            Files.move(staging, Files.createDirectories(shared.resolve(shard)).resolve(name));
            names.add(name);
            return locator;
        } finally {
            Files.deleteIfExists(staging);
        }
    }

    private static void append(OutputStream out, Frame.Builder frame) throws IOException {
        LocalBackupMain.frame(out, normalizeFrameForExport(frame.build()).encode());
    }

    static void check(BooleanSupplier cancelled) throws IOException {
        if (cancelled.getAsBoolean()) throw new IOException("Export cancelled");
    }

    private static TreeCandidate describe(Path folder, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        List<CandidateFile> files = new ArrayList<>();
        Map<String, Path> byName = new HashMap<>();
        byte[] buffer = new byte[16 * 1024];
        try (var listing = Files.walk(folder)) {
            var paths = listing.iterator();
            while (paths.hasNext()) {
                Path file = paths.next();
                if (!Files.isRegularFile(file)) continue;
                check(cancelled);
                var digest = MessageDigest.getInstance("SHA-256");
                try (InputStream in = Files.newInputStream(file)) {
                    int n;
                    while ((n = in.read(buffer)) != -1) {
                        check(cancelled);
                        digest.update(buffer, 0, n);
                    }
                }
                String path = folder.relativize(file).toString().replace(java.io.File.separatorChar, '/');
                files.add(new CandidateFile(path, Files.size(file), ByteString.of(digest.digest()).hex()));
                byName.put(path, file);
            }
        }
        return new TreeCandidate() {
            @Override public List<CandidateFile> files() { return List.copyOf(files); }
            @Override public InputStream open(String path) throws IOException {
                Path file = byName.get(path);
                if (file == null) throw new IOException("Unknown export file");
                return Files.newInputStream(file);
            }
        };
    }
}
