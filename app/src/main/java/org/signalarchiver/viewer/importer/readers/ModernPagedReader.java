package org.signalarchiver.viewer.importer.readers;

import com.example.signalarchivereader.backup.LegacyLayoutReader;
import org.signal.archive.proto.BackupInfo;
import org.signal.archive.proto.ChatItem;
import org.signal.archive.proto.FilePointer;
import org.signal.archive.proto.Frame;
import org.signal.archive.proto.Quote;
import org.signal.archive.proto.Recipient;
import org.signalarchiver.viewer.importer.ModernSnapshotLayout;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;

/** Projects authenticated on-device frames into one source-local, paged archive. */
public final class ModernPagedReader implements ModernEncryptedStream.Consumer {
    private static final int MAX_IDENTITIES = 200_000;
    private static final int MAX_MESSAGES = 1_000_000;
    private static final int MAX_MEDIA = 100_000;
    private final ModernSnapshotLayout.Entry sharedMedia;
    private final LegacyLayoutReader.Sink mediaSink;
    private final LegacyLayoutReader.MessageSink messages;
    private final BooleanSupplier cancelled;
    private final FrameSink evidence;
    private final Map<Long, String> recipientNames = new HashMap<>();
    private final Map<Long, String> threadNames = new HashMap<>();
    private final Set<Long> chats = new HashSet<>();
    private final Set<Long> contacts = new HashSet<>();
    private final Map<Long, Long> directPeers = new HashMap<>();
    private final List<LegacyLayoutReader.Media> media = new ArrayList<>();
    private final List<LegacyLayoutReader.Call> calls = new ArrayList<>();
    private final Map<String, DocumentTreeEntries> files = new HashMap<>();
    private final Map<String, ModernSnapshotLayout.Entry> shards = new HashMap<>();
    private boolean indexedMedia;
    private long ordinal;
    private long self;
    private int count;
    private int omitted;
    private int missingMedia;
    private boolean complete = true;
    private long retainedBytes;

    public interface FrameSink {
        void accept(long ordinal, byte[] encoded) throws IOException;
    }

    public record Projection(LegacyLayoutReader.Source source, int omittedMessages,
                             byte[] backupId, boolean exportable, ModernVaultRows.VerifiedBatch compact) {}

    private ModernVaultRows.Staging compact;

    private ModernPagedReader(ModernSnapshotLayout.Entry sharedMedia, LegacyLayoutReader.Sink mediaSink,
                              LegacyLayoutReader.MessageSink messages, FrameSink evidence, BooleanSupplier cancelled) {
        this.sharedMedia = sharedMedia;
        this.mediaSink = mediaSink;
        this.messages = messages;
        this.evidence = evidence;
        this.cancelled = cancelled;
        if (evidence != null) compact = new ModernVaultRows.Staging(sharedMedia, cancelled);
    }

    public static Projection read(ModernSnapshotLayout.Snapshot snapshot, char[] key, Path spool,
                                  LegacyLayoutReader.Sink media, LegacyLayoutReader.MessageSink messages,
                                  BooleanSupplier cancelled) throws IOException {
        return read(snapshot, key, spool, media, messages, null, cancelled);
    }

    public static Projection read(ModernSnapshotLayout.Snapshot snapshot, char[] key, Path spool,
                                  LegacyLayoutReader.Sink media, LegacyLayoutReader.MessageSink messages,
                                  FrameSink evidence, BooleanSupplier cancelled) throws IOException {
        return read(snapshot, key, spool, media, messages, evidence, null, cancelled);
    }

    public static Projection read(ModernSnapshotLayout.Snapshot snapshot, char[] key, Path spool,
                                  LegacyLayoutReader.Sink media, LegacyLayoutReader.MessageSink messages,
                                  FrameSink evidence, byte[] priorLegacyBackupId,
                                  BooleanSupplier cancelled) throws IOException {
        return read(snapshot, key, spool, media, messages, evidence, priorLegacyBackupId, false, cancelled);
    }

    public static Projection read(ModernSnapshotLayout.Snapshot snapshot, char[] key, Path spool,
                                  LegacyLayoutReader.Sink media, LegacyLayoutReader.MessageSink messages,
                                  FrameSink evidence, byte[] priorLegacyBackupId,
                                  boolean preferNativeWhenEmpty, BooleanSupplier cancelled) throws IOException {
        var reader = new ModernPagedReader(snapshot.sharedMedia(), media, messages, evidence, cancelled);
        try {
            var main = ModernDocumentImport.read(snapshot, key, spool, reader, cancelled);
            if (reader.self == 0 || (reader.count == 0 && reader.calls.isEmpty())) {
                throw new ModernImportFailure(ModernImportFailure.Stage.RECORDS, null);
            }
            var source = new LegacyLayoutReader.Source(main.sourceSha256(), List.of(), reader.count,
                    reader.media, reader.threadNames, reader.recipientNames, reader.missingMedia,
                    List.copyOf(reader.calls));

            boolean validNativeId = main.backupId() != null && main.backupId().length == 16;
            boolean matchingPrior = validNativeId && priorLegacyBackupId != null
                    && java.security.MessageDigest.isEqual(priorLegacyBackupId, main.backupId());

            // Incomplete evidence keeps the existing placement decision.
            if (reader.complete && evidence != null && reader.compact != null
                    && ((preferNativeWhenEmpty && validNativeId)
                        || matchingPrior
                        || reader.compact.exceededExportEvidenceBudget())) {
                reader.dropCompact();
            }
            return new Projection(source, reader.omitted, main.backupId(),
                    reader.complete && evidence != null,
                    reader.compact == null ? null : reader.compact.finish(main));
        } catch (ModernEncryptedStream.StreamException e) {
            throw new ModernImportFailure(ModernImportFailure.of(e), e);
        } finally {
            reader.dropCompact();
        }
    }

    @Override public void onBackupInfo(byte[] bytes) throws ModernEncryptedStream.StreamException {
        try {
            if (BackupInfo.ADAPTER.decode(bytes).version != 1) throw new IOException("Backup header version");
            retainFrame(0, bytes);
            if (compact != null) compact.onBackupInfo(bytes);
        } catch (IOException e) {
            throw rejected(e);
        }
    }

    @Override public void onFrame(byte[] bytes) throws ModernEncryptedStream.StreamException {
        byte[] compactMedia = null;
        try {
            if (cancelled.getAsBoolean()) throw new IOException("Import cancelled");
            Frame frame = Frame.ADAPTER.decode(bytes);
            byte[] retained = bytes;
            if ((++ordinal == 1) != (frame.account != null)) throw new IOException("Account frame order");
            if (frame.recipient != null) {
                recipient(frame.recipient);
            } else if (frame.chat != null) {
                long id = frame.chat.id;
                long peer = frame.chat.recipientId;
                if (chats.size() >= MAX_IDENTITIES) throw limit();
                if (id <= 0 || !recipientNames.containsKey(peer) || !chats.add(id)) {
                    throw new IOException("Invalid chat identity");
                }
                String title = recipientNames.get(peer);
                if (title != null) threadNames.put(id, title);
                if (contacts.contains(peer)) directPeers.put(id, peer);
            } else if (frame.chatItem != null) {
                if (frame.chatItem.expiresInMs != null || frame.chatItem.expireStartDate != null) dropCompact();
                var standard = frame.chatItem.standardMessage;
                if (compact != null && standard != null && standard.longText == null
                        && standard.attachments.size() == 1) {
                    var pointer = standard.attachments.get(0).pointer;
                    var locator = pointer == null ? null : pointer.locatorInfo;
                    if (locator != null && locator.size > 0 && locator.size <= ModernVaultRows.MAX_ATTACHMENT_BYTES) {
                        compactMedia = new byte[locator.size];
                    }
                }
                if (standard != null && (standard.longText != null || standard.quote != null
                        || !frame.chatItem.revisions.isEmpty()
                        || (standard.text != null && standard.text.bodyRanges != null
                            && !standard.text.bodyRanges.isEmpty()))) dropCompact();
                ChatItem normalized = message(frame.chatItem, compactMedia);
                if (normalized != frame.chatItem) retained = frame.newBuilder().chatItem(normalized).build().encode();
            } else if (frame.account == null) {
                complete = false;
            }
            if (frame.unknownFields().size() != 0) complete = false;
            retainFrame(ordinal, retained);
            if (compact != null) {
                try {
                    compact.acceptFrame(frame, bytes.length, true, compactMedia);
                } catch (ModernEncryptedStream.StreamException unsupported) {
                    dropCompact();
                }
            }
        } catch (IOException e) {
            throw rejected(e);
        } finally {
            if (compactMedia != null) Arrays.fill(compactMedia, (byte) 0);
        }
    }

    private void dropCompact() {
        if (compact == null) return;
        compact.wipe();
        compact = null;
    }

    private void retainFrame(long index, byte[] bytes) throws IOException {
        if (bytes.length > 512 * 1024 || retainedBytes + bytes.length + 5 > (512L << 20)) complete = false;
        if (complete && evidence != null) {
            evidence.accept(index, bytes);
            retainedBytes += bytes.length + 5;
        }
    }

    private void recipient(Recipient recipient) throws IOException {
        if (recipientNames.size() >= MAX_IDENTITIES) throw limit();
        long id = recipient.id;
        if (id <= 0 || recipientNames.containsKey(id)) throw new IOException("Invalid recipient identity");
        String name = null;
        if (recipient.self != null) {
            if (self != 0) throw new IOException("Duplicate self");
            self = id;
            name = "Note to Self";
        } else if (recipient.contact != null) {
            contacts.add(id);
            name = ModernVaultRows.contactDisplayName(recipient.contact);
        } else if (recipient.group != null) {
            var group = recipient.group.snapshot;
            name = group == null || group.title == null ? null :
                    ModernVaultRows.sanitizeDisplayName(group.title.title);
            if (name == null) name = "Group";
        } else if (recipient.releaseNotes != null) {
            name = "Signal";
        }
        recipientNames.put(id, name);
    }

    private ChatItem message(ChatItem item, byte[] compactMedia) throws IOException {
        if (count + omitted + calls.size() >= MAX_MESSAGES) throw limit();
        if (!chats.contains(item.chatId) || item.dateSent < 0) throw new IOException("Invalid chat item");
        var standard = item.standardMessage;
        if (standard == null) {
            if (item.remoteDeletedMessage != null && item.remoteDeletedMessage.unknownFields().size() == 0
                    && item.unknownFields().size() == 0 && item.revisions.isEmpty()
                    && recipientNames.containsKey(item.authorId)
                    && (item.authorId == self ? item.outgoing != null : item.incoming != null)) {
                dropCompact();
                retainMessage(item, "modern:" + ordinal, "Message deleted");
                return item;
            }
            if (retainViewOnceMarker(item) || retainDirectNotice(item)) return item;
            if (!retainCall(item)) {
                omitted++;
                complete = false;
            }
            if (!recipientNames.containsKey(item.authorId) || item.unknownFields().size() != 0
                    || !item.revisions.isEmpty()) complete = false;
            return item;
        }
        var quote = standard.quote;
        if (!textRevisions(item) || item.unknownFields().size() != 0 || standard.unknownFields().size() != 0
                || !standard.linkPreview.isEmpty() || (quote != null
                && (!recipientNames.containsKey(quote.authorId) || quote.unknownFields().size() != 0))) complete = false;
        if (!recipientNames.containsKey(item.authorId)) throw new IOException("Undeclared message author");
        String key = "modern:" + ordinal;
        String body = standard.text == null ? null : standard.text.body;
        int mediaIndex = 0;
        var attachments = new ArrayList<>(standard.attachments);
        boolean normalized = false;
        for (var attachment : standard.attachments) {
            if (attachment.unknownFields().size() != 0) complete = false;
            if (!retain(attachment.pointer, key, ++mediaIndex, compactMedia)) {
                dropCompact();
                if (attachment.pointer != null && complete) {
                    var unavailable = attachment.pointer.newBuilder()
                            .locatorInfo(new FilePointer.LocatorInfo.Builder().build())
                            .incrementalMac(null).incrementalMacChunkSize(null).build();
                    attachments.set(mediaIndex - 1, attachment.newBuilder()
                            .pointer(unavailable).wasDownloaded(false).build());
                    normalized = true;
                }
            }
        }
        if (standard.longText != null && !retain(standard.longText, key, ++mediaIndex, null)) {
            // A missing long-text file can contain part of the actual message body.
            complete = false;
        }
        if (quote != null) {
            var quoted = new ArrayList<Quote.QuotedAttachment>();
            boolean thumbnailsChanged = false;
            for (var part : quote.attachments) {
                if (part.unknownFields().size() != 0) complete = false;
                var thumbnail = part.thumbnail;
                if (thumbnail != null) {
                    if (thumbnail.unknownFields().size() != 0) complete = false;
                    if (!retain(thumbnail.pointer, key, ++mediaIndex, null) && complete) {
                        part = part.newBuilder().thumbnail(null).build();
                        thumbnailsChanged = true;
                    }
                }
                quoted.add(part);
            }
            if (thumbnailsChanged) {
                quote = quote.newBuilder().attachments(quoted).build();
                normalized = true;
            }
        }
        retainMessage(item, key, body);
        if (!normalized) return item;
        return item.newBuilder().standardMessage(standard.newBuilder().attachments(attachments).quote(quote).build()).build();
    }

    private boolean textRevisions(ChatItem item) {
        if (item.revisions.isEmpty()) return true;
        if (item.revisions.size() > 256) return false;
        for (ChatItem older : item.revisions) {
            var standard = older.standardMessage;
            if (older.authorId != item.authorId || older.chatId != item.chatId
                    || (older.incoming != null) != (item.incoming != null)
                    || (older.outgoing != null) != (item.outgoing != null)
                    || !older.revisions.isEmpty() || older.unknownFields().size() != 0 || standard == null
                    || standard.text == null || !standard.attachments.isEmpty() || standard.longText != null
                    || !standard.linkPreview.isEmpty() || standard.unknownFields().size() != 0) return false;
            var quote = standard.quote;
            if (quote != null && (!quote.attachments.isEmpty() || !recipientNames.containsKey(quote.authorId)
                    || quote.unknownFields().size() != 0)) return false;
        }
        return true;
    }

    private void retainMessage(ChatItem item, String key, String body) throws IOException {
        long type = item.outgoing != null && item.authorId == self ? 23 : item.incoming != null ? 20 : 0;
        long received = item.incoming != null ? item.incoming.dateReceived :
                item.outgoing != null ? item.outgoing.dateReceived : item.dateSent;
        try {
            messages.accept(new LegacyLayoutReader.Message(key, item.chatId, item.dateSent,
                    Math.max(0, received), type, item.authorId, body));
        } catch (IOException failure) {
            throw new ModernImportFailure(ModernImportFailure.Stage.STORAGE, failure);
        }
        count++;
    }

    private boolean retainViewOnceMarker(ChatItem item) throws IOException {
        Long peer = directPeers.get(item.chatId);
        if (item.viewOnceMessage == null || peer == null || !recipientNames.containsKey(self)
                || !recipientNames.containsKey(peer) || !LocalViewOnceMarker.matches(item, peer, self)) return false;
        dropCompact();
        retainMessage(item, "modern:" + ordinal, "View-once message");
        return true;
    }

    private boolean retainDirectNotice(ChatItem item) throws IOException {
        Long peer = directPeers.get(item.chatId);
        if (peer == null || !recipientNames.containsKey(item.authorId)
                || !DirectChatNotice.matches(item, peer, self)) return false;
        var update = item.updateMessage;
        String body;
        if (update.expirationTimerChange != null) {
            long duration = update.expirationTimerChange.expiresInMs;
            body = duration == 0 ? "Disappearing-message timer turned off"
                    : "Disappearing-message timer changed to " + durationLabel(duration);
        } else {
            body = switch (update.simpleUpdate.type) {
                case IDENTITY_UPDATE -> "Safety number changed";
                case IDENTITY_VERIFIED -> "Safety number marked as verified";
                case IDENTITY_DEFAULT -> "Safety number marked as unverified";
                case MESSAGE_REQUEST_ACCEPTED -> "Message request accepted";
                default -> throw new IllegalStateException("Unexpected direct-chat notice");
            };
        }
        dropCompact();
        retainMessage(item, "modern:" + ordinal, body);
        return true;
    }

    private static String durationLabel(long millis) {
        if (millis % 86_400_000 == 0) return millis / 86_400_000 + " d";
        if (millis % 3_600_000 == 0) return millis / 3_600_000 + " h";
        if (millis % 60_000 == 0) return millis / 60_000 + " min";
        if (millis % 1_000 == 0) return millis / 1_000 + " s";
        return millis + " ms";
    }

    private boolean retainCall(ChatItem item) throws IOException {
        var update = item.updateMessage;
        if (update == null || (update.individualCall == null && update.groupCall == null)) return false;
        if (calls.size() >= MAX_MEDIA) throw limit();
        long started;
        String type;
        String direction;
        String state;
        if (update.individualCall != null) {
            var call = update.individualCall;
            started = call.startedCallTimestamp;
            type = switch (call.type) {
                case AUDIO_CALL -> "Voice";
                case VIDEO_CALL -> "Video";
                default -> null;
            };
            direction = switch (call.direction) {
                case INCOMING -> "Incoming";
                case OUTGOING -> "Outgoing";
                default -> null;
            };
            state = switch (call.state) {
                case ACCEPTED -> "Accepted";
                case NOT_ACCEPTED -> "Not accepted";
                case MISSED, MISSED_NOTIFICATION_PROFILE -> "Missed";
                default -> null;
            };
        } else {
            var call = update.groupCall;
            started = call.startedCallTimestamp;
            type = "Group";
            direction = call.state == org.signal.archive.proto.GroupCall.State.OUTGOING_RING ? "Outgoing" : null;
            state = switch (call.state) {
                case GENERIC -> "Started";
                case JOINED -> "Joined";
                case RINGING -> "Ringing";
                case ACCEPTED -> "Accepted";
                case DECLINED -> "Declined";
                case MISSED, MISSED_NOTIFICATION_PROFILE -> "Missed";
                case OUTGOING_RING -> "Started";
                default -> null;
            };
        }
        calls.add(new LegacyLayoutReader.Call("modern:call:" + ordinal,
                started > 0 ? started : item.dateSent, threadNames.get(item.chatId), type, direction, state));
        return true;
    }

    private boolean retain(FilePointer pointer, String parent, int index, byte[] compactMedia) throws IOException {
        if (media.size() + missingMedia >= MAX_MEDIA) throw limit();
        var locator = pointer == null ? null : pointer.locatorInfo;
        if (pointer == null) complete = false;
        if (pointer != null && (pointer.unknownFields().size() != 0
                || (locator != null && locator.unknownFields().size() != 0))) complete = false;
        if (locator == null) {
            complete = false;
            missingMedia++;
            return false;
        }
        if (locator.localKey == null) {
            if (!hasRecognizedUnavailableLocator(locator)) complete = false;
            missingMedia++;
            return false;
        }
        long size = Integer.toUnsignedLong(locator.size);
        if (size > ModernMediaStream.MAX_SIZE) throw limit();
        if (locator.plaintextHash == null || size == 0) {
            complete = false;
            missingMedia++;
            return false;
        }
        byte[] key = locator.localKey.toByteArray();
        byte[] hash = locator.plaintextHash.toByteArray();
        try {
            if (key.length != 64 || hash.length != 32) throw new IOException("Invalid media locator");
            var entry = sharedMedia == null ? null : localFile(ModernVaultRows.mediaName(key, hash));
            if (entry == null) {
                missingMedia++;
                return false;
            }
            try (InputStream input = entry.open(); OutputStream pending = mediaSink.open(ordinal, index, size)) {
                OutputStream destination = compactMedia == null ? pending : new OutputStream() {
                    private int offset;

                    @Override public void write(int value) throws IOException {
                        pending.write(value);
                        compactMedia[offset++] = (byte) value;
                    }

                    @Override public void write(byte[] bytes, int start, int count) throws IOException {
                        pending.write(bytes, start, count);
                        System.arraycopy(bytes, start, compactMedia, offset, count);
                        offset += count;
                    }
                };
                ModernMediaStream.copy(input, destination, key, hash, (int) size, cancelled);
            }
            String mime = ModernVaultRows.sanitizeDisplayName(pointer.contentType);
            String name = ModernVaultRows.sanitizeDisplayName(pointer.fileName);
            media.add(new LegacyLayoutReader.Media(ordinal, index, parent, size, mime, name));
            return true;
        } catch (IOException | GeneralSecurityException e) {
            throw new ModernImportFailure(ModernImportFailure.Stage.MEDIA, e);
        } finally {
            Arrays.fill(key, (byte) 0);
            Arrays.fill(hash, (byte) 0);
        }
    }

    private static boolean hasRecognizedUnavailableLocator(FilePointer.LocatorInfo locator) {
        if (locator.encode().length == 0) return true;
        if (locator.key == null || locator.key.size() != 64) return false;
        boolean transit = locator.transitCdnKey != null && !locator.transitCdnKey.isBlank();
        if (transit != (locator.transitCdnNumber != null)) return false;
        if (!transit && (locator.transitCdnKey != null || locator.transitTierUploadTimestamp != null)) return false;
        boolean hasHash = locator.plaintextHash != null && locator.plaintextHash.size() == 32;
        boolean hasTransitDigest = transit && locator.encryptedDigest != null && locator.encryptedDigest.size() == 32;
        return hasHash || hasTransitDigest;
    }

    private DocumentTreeEntries localFile(String name) throws IOException {
        if (!indexedMedia) {
            for (var entry : sharedMedia.children()) {
                if (cancelled.getAsBoolean()) throw new IOException("Import cancelled");
                if (entry.directory()) {
                    if (shards.put(entry.name(), entry) != null) throw new IOException("Duplicate media directory");
                } else {
                    indexFile(entry);
                }
            }
            indexedMedia = true;
        }
        var prefix = name.substring(0, 2);
        var shard = shards.remove(prefix);
        if (shard != null) {
            for (var entry : shard.children()) {
                if (cancelled.getAsBoolean()) throw new IOException("Import cancelled");
                if (!entry.directory() && entry.name().startsWith(prefix)) indexFile(entry);
            }
        }
        return files.get(name);
    }

    private void indexFile(ModernSnapshotLayout.Entry file) throws IOException {
        if (!(file instanceof DocumentTreeEntries document) || files.put(file.name(), document) != null) {
            throw new IOException("Ambiguous media entry");
        }
        if (files.size() > MAX_MEDIA) throw limit();
    }

    private static ModernImportFailure limit() {
        return new ModernImportFailure(ModernImportFailure.Stage.LIMIT, null);
    }

    private static ModernEncryptedStream.StreamException rejected(IOException cause) {
        return new ModernEncryptedStream.StreamException(
                ModernEncryptedStream.Reason.CONSUMER, "Modern viewer projection failed", cause);
    }
}
