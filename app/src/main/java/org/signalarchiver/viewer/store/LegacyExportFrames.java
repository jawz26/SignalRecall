package org.signalarchiver.viewer.store;

import com.example.signalarchivereader.backup.LegacyLayoutReader;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import okio.ByteString;
import org.signal.archive.proto.AccountData;
import org.signal.archive.proto.BackupInfo;
import org.signal.archive.proto.BodyRange;
import org.signal.archive.proto.Chat;
import org.signal.archive.proto.ChatItem;
import org.signal.archive.proto.ChatUpdateMessage;
import org.signal.archive.proto.Contact;
import org.signal.archive.proto.ExpirationTimerChatUpdate;
import org.signal.archive.proto.FilePointer;
import org.signal.archive.proto.Frame;
import org.signal.archive.proto.Group;
import org.signal.archive.proto.GroupCall;
import org.signal.archive.proto.IndividualCall;
import org.signal.archive.proto.MessageAttachment;
import org.signal.archive.proto.Quote;
import org.signal.archive.proto.Recipient;
import org.signal.archive.proto.RemoteDeletedMessage;
import org.signal.archive.proto.Self;
import org.signal.archive.proto.StandardMessage;
import org.signal.archive.proto.Text;

/** Converts the proven legacy history to export frames while its source transaction is active. */
final class LegacyExportFrames {
    private LegacyExportFrames() {}

    static boolean capture(LegacyLayoutReader.Source source, VaultModernFrames.Writer writer,
                        BooleanSupplier cancelled) throws IOException {
        var history = source.exportHistory();
        if (history == null) return false;
        return capture(source, history, writer, visitor -> {
            for (var message : history.messages()) visitor.accept(message, List.of());
        }, null, java.util.Map::of, System.currentTimeMillis(), cancelled);
    }

    @FunctionalInterface interface MessageVisitor {
        void accept(LegacyLayoutReader.ExportMessage message, List<LegacyLayoutReader.ExportMessage> previous) throws IOException;
    }

    @FunctionalInterface interface MessageStream {
        void read(MessageVisitor visitor) throws IOException;
    }

    static boolean capture(LegacyLayoutReader.Source source, LegacyLayoutReader.ExportHistory history,
            VaultModernFrames.Writer writer, MessageStream messages, LegacyAuxiliaryFrames extras,
            java.util.function.Supplier<java.util.Map<LegacyLayoutReader.ExportOmission, Integer>> omissions,
            long snapshotTime, BooleanSupplier cancelled) throws IOException {
        var contacts = new HashMap<Long, Long>();
        var chats = new HashMap<Long, Long>();
        var chatByPeer = new HashMap<Long, Long>();
        for (var chat : history.chats()) {
            if (chatByPeer.putIfAbsent(chat.peer(), chat.id()) != null) return false;
        }
        var attachments = new HashMap<String, Integer>();
        for (var media : source.media()) {
            if (media.size() > Integer.MAX_VALUE) return false;
            attachments.merge(media.parent(), 1, Integer::sum);
        }
        var slots = new HashMap<String, List<MessageAttachment>>();
        var quoted = new HashMap<String, List<Quote.QuotedAttachment>>();
        var roles = new HashMap<String, java.io.ByteArrayOutputStream>();
        for (var slot : source.mediaSlots()) {
            if (slot.quoted()) roles.computeIfAbsent(slot.parent(), unused -> new java.io.ByteArrayOutputStream());
        }
        for (var slot : source.mediaSlots()) {
            var routing = roles.get(slot.parent());
            if (slot.available() && routing != null) {
                routing.write(slot.quoted() ? VaultModernFrames.QUOTE_THUMBNAIL : VaultModernFrames.REGULAR_ATTACHMENT);
            }
            if (slot.quoted()) {
                quoted.computeIfAbsent(slot.parent(), unused -> new ArrayList<>()).add(
                        new Quote.QuotedAttachment.Builder().fileName(slot.name()).contentType(slot.quoteTargetMime())
                                .thumbnail(slot.available() ? new MessageAttachment.Builder().wasDownloaded(true).build() : null)
                                .build());
            } else if (routing != null || source.missingMedia() > 0) {
                var attachment = new MessageAttachment.Builder().wasDownloaded(slot.available());
                if (!slot.available()) {
                    attachment.pointer(new FilePointer.Builder().fileName(slot.name()).contentType(slot.mime())
                            .locatorInfo(new FilePointer.LocatorInfo.Builder().build()).build());
                }
                slots.computeIfAbsent(slot.parent(), unused -> new ArrayList<>()).add(attachment.build());
            }
        }
        writer.addLegacy(null, 0, new BackupInfo.Builder().version(1)
                .backupTimeMs(snapshotTime).build().encode());
        byte[] profile = new byte[32];
        new SecureRandom().nextBytes(profile);
        try {
            writer.addLegacy(null, 0, new Frame.Builder().account(new AccountData.Builder()
                    .profileKey(ByteString.of(profile)).build()).build().encode());
        } finally { Arrays.fill(profile, (byte) 0); }
        writer.addLegacy(null, 0, new Frame.Builder().recipient(new Recipient.Builder().id(1)
                .self(new Self.Builder().build()).build()).build().encode());
        long next = 2;
        var contactIds = new HashMap<UUID, Long>();
        for (var entry : new java.util.TreeMap<>(history.contacts()).entrySet()) {
            OfflineSnapshot.check(cancelled);
            var value = entry.getValue();
            var previous = value.aci() == null ? null : contactIds.get(value.aci());
            if (previous != null) {
                contacts.put(entry.getKey(), previous);
                continue;
            }
            long recipientId = next++;
            contacts.put(entry.getKey(), recipientId);
            var contact = new Contact.Builder();
            if (value.aci() != null) {
                contactIds.put(value.aci(), recipientId);
                contact.aci(uuid(value.aci()));
            } else if (value.e164() != null) {
                contact.e164(value.e164());
            } else {
                throw new IOException("Contact has no exportable identity");
            }
            var registration = entry.getValue().registration();
            if (registration.registered()) {
                contact.registered(new Contact.Registered.Builder().build());
            } else {
                contact.notRegistered(new Contact.NotRegistered.Builder()
                        .unregisteredTimestamp(registration.unregisteredAt()).build());
            }
            if (entry.getValue().name() != null) contact.systemGivenName(entry.getValue().name());
            writer.addLegacy(null, 0, new Frame.Builder().recipient(new Recipient.Builder().id(recipientId)
                    .contact(contact.build()).build()).build().encode());
        }
        for (var chat : history.chats()) {
            OfflineSnapshot.check(cancelled);
            if (chat.group() == null) continue;
            long recipientId = next++;
            contacts.put(chat.peer(), recipientId);
            writer.addLegacy(null, 0, new Frame.Builder().recipient(new Recipient.Builder().id(recipientId)
                    .group(group(chat.group(), history.self())).build()).build().encode());
        }
        long nextChat = 1;
        for (var chat : history.chats()) {
            OfflineSnapshot.check(cancelled);
            long id = nextChat++;
            chats.put(chat.id(), id);
            writer.addLegacy(null, 0, new Frame.Builder().chat(new Chat.Builder().id(id)
                    .recipientId(contacts.getOrDefault(chat.peer(), 1L)).build()).build().encode());
        }
        messages.read((entry, previous) -> {
            OfflineSnapshot.check(cancelled);
            var value = entry.value();
            var item = item(chats.get(value.thread()), contacts.getOrDefault(entry.author(), 1L),
                    value.sent(), value.received(), entry.outgoing());
            var simple = LegacyLayoutReader.simpleNotice(value.type());
            if (entry.timerChangeMs() != null || simple != null) {
                var update = new ChatUpdateMessage.Builder();
                if (simple != null) {
                    update.simpleUpdate(new org.signal.archive.proto.SimpleChatUpdate.Builder().type(
                            org.signal.archive.proto.SimpleChatUpdate.Type.valueOf(simple.name())).build());
                } else {
                    update.expirationTimerChange(new ExpirationTimerChatUpdate.Builder().expiresInMs(entry.timerChangeMs()).build());
                }
                item.authorId(contacts.getOrDefault(entry.author(), 1L)).incoming(null).outgoing(null)
                        .directionless(new ChatItem.DirectionlessMessageDetails.Builder().build());
                writer.addLegacy(null, 0, new Frame.Builder()
                        .chatItem(item.updateMessage(update.build()).build()).build().encode());
                return;
            }
            if (entry.remoteDeleted()) {
                writer.addLegacy(null, 0, new Frame.Builder()
                        .chatItem(item.remoteDeletedMessage(new RemoteDeletedMessage.Builder().build()).build())
                        .build().encode());
                return;
            }
            if (entry.viewOnce()) {
                var marker = new org.signal.archive.proto.ViewOnceMessage.Builder();
                if (extras != null) marker.reactions(extras.apply(value.key(), contacts, item));
                writer.addLegacy(null, 0, new Frame.Builder()
                        .chatItem(item.viewOnceMessage(marker.build()).build()).build().encode());
                return;
            }
            var timer = entry.timer();
            if (timer != null) {
                item.expiresInMs(timer.durationMs()).expireStartDate(timer.startMs())
                        .incoming(new ChatItem.IncomingMessageDetails.Builder().dateReceived(value.received())
                                .read(timer.read()).build());
            }
            item.standardMessage(standard(entry, item, slots.get(value.key()),
                    quoted.getOrDefault(value.key(), List.of()), contacts, extras));
            if (!previous.isEmpty()) {
                var edits = new ArrayList<ChatItem>();
                for (var revision : previous) {
                    var old = revision.value();
                    var revisionItem = item(chats.get(old.thread()), contacts.getOrDefault(revision.author(), 1L),
                            old.sent(), old.received(), revision.outgoing());
                    edits.add(revisionItem.standardMessage(standard(revision, revisionItem, null, List.of(), contacts, extras)).build());
                }
                item.revisions(edits);
            }
            var routing = roles.get(value.key());
            byte[] attachmentRoles = routing == null || routing.size() == 0 ? null : routing.toByteArray();
            if (attachmentRoles != null && entry.quote() == null) {
                for (int i = 0; i < attachmentRoles.length; i++) {
                    if (attachmentRoles[i] == VaultModernFrames.QUOTE_THUMBNAIL) {
                        attachmentRoles[i] = VaultModernFrames.OMITTED_THUMBNAIL;
                    }
                }
            }
            writer.addLegacy(value.key(), attachments.getOrDefault(value.key(), 0), attachmentRoles,
                    new Frame.Builder().chatItem(item.build()).build().encode());
        });
        for (var call : history.calls()) {
            OfflineSnapshot.check(cancelled);
            long chat = chats.get(chatByPeer.get(call.peer()));
            if (call.group() != null) {
                writer.addLegacy(null, 0, groupCall(chat, call, contacts).encode());
                continue;
            }
            boolean outgoing = call.direction() == 1;
            var event = new IndividualCall.Builder().callId(call.id()).startedCallTimestamp(call.time()).read(call.read())
                    .type(call.type() == 0 ? IndividualCall.Type.AUDIO_CALL : IndividualCall.Type.VIDEO_CALL)
                    .direction(outgoing ? IndividualCall.Direction.OUTGOING : IndividualCall.Direction.INCOMING)
                    .state(switch ((int) call.state()) {
                        case 0, 1, 6 -> IndividualCall.State.ACCEPTED;
                        case 2, 8 -> IndividualCall.State.NOT_ACCEPTED;
                        case 3 -> IndividualCall.State.MISSED;
                        case 10 -> IndividualCall.State.MISSED_NOTIFICATION_PROFILE;
                        default -> throw new IOException("Unsupported archived call state");
                    }).build();
            var item = item(chat, contacts.get(call.peer()), call.sent(),
                    call.received(), outgoing).updateMessage(new ChatUpdateMessage.Builder().individualCall(event).build()).build();
            writer.addLegacy(null, 0, new Frame.Builder().chatItem(item).build().encode());
        }
        writer.finishLegacy(history.self(), history.boundBackupId(), omissions.get());
        return true;
    }

    private static Frame groupCall(long chat, LegacyLayoutReader.ExportCall call, Map<Long, Long> contacts)
            throws IOException {
        var group = call.group();
        var event = new GroupCall.Builder().callId(call.id()).startedCallTimestamp(call.time())
                .endedCallTimestamp(group.ended()).read(call.read())
                .ringerRecipientId(groupCallEndpoint(group.ringer(), contacts))
                .startedCallRecipientId(groupCallEndpoint(group.starter(), contacts))
                .state(switch ((int) call.state()) {
                    case 0, 2, 5 -> GroupCall.State.GENERIC;
                    case 1 -> GroupCall.State.ACCEPTED;
                    case 3 -> GroupCall.State.MISSED;
                    case 6 -> GroupCall.State.JOINED;
                    case 7 -> GroupCall.State.RINGING;
                    case 8 -> GroupCall.State.DECLINED;
                    case 9 -> GroupCall.State.OUTGOING_RING;
                    case 10 -> GroupCall.State.MISSED_NOTIFICATION_PROFILE;
                    default -> throw new IOException("Unsupported archived group call state");
                }).build();
        var item = new ChatItem.Builder().chatId(chat).dateSent(call.sent())
                .authorId(groupCallEndpoint(group.author(), contacts))
                .directionless(new ChatItem.DirectionlessMessageDetails.Builder().build())
                .updateMessage(new ChatUpdateMessage.Builder().groupCall(event).build()).build();
        return new Frame.Builder().chatItem(item).build();
    }

    private static Long groupCallEndpoint(Long recipient, Map<Long, Long> contacts) throws IOException {
        if (recipient == null) return null;
        if (recipient == 0) return 1L;
        Long mapped = contacts.get(recipient);
        if (mapped == null) throw new IOException("Group call recipient is not mapped");
        return mapped;
    }

    private static StandardMessage standard(LegacyLayoutReader.ExportMessage entry, ChatItem.Builder item,
            List<MessageAttachment> slots, List<Quote.QuotedAttachment> quoted,
            java.util.Map<Long, Long> contacts, LegacyAuxiliaryFrames extras) {
        var message = new StandardMessage.Builder();
        var value = entry.value();
        if (value.body() != null) {
            var ranges = new ArrayList<BodyRange>();
            for (var range : entry.ranges()) {
                var span = new BodyRange.Builder().start(range.start()).length(range.length());
                if (range.style() != null) span.style(BodyRange.Style.valueOf(range.style().name()));
                else span.mentionAci(uuid(range.mention()));
                ranges.add(span.build());
            }
            message.text(new Text.Builder().body(value.body()).bodyRanges(ranges).build());
        }
        var quote = entry.quote();
        if (quote != null) {
            var wire = new Quote.Builder().authorId(contacts.getOrDefault(quote.author(), 1L))
                    .type(Quote.Type.NORMAL).attachments(quoted);
            if (quote.body() != null) wire.text(new Text.Builder().body(quote.body()).build());
            if (!quote.missing()) wire.targetSentTimestamp(quote.sent());
            message.quote(wire.build());
        }
        if (slots != null) message.attachments(slots);
        if (extras != null) message.reactions(extras.apply(value.key(), contacts, item));
        return message.build();
    }

    private static ByteString uuid(UUID id) {
        return ByteString.of(ByteBuffer.allocate(16).putLong(id.getMostSignificantBits())
                .putLong(id.getLeastSignificantBits()).array());
    }

    private static Group group(LegacyLayoutReader.ExportGroup value, UUID self) {
        var source = value.snapshot();
        var snapshot = new Group.GroupSnapshot.Builder()
                .title(new Group.GroupAttributeBlob.Builder().title(source.title()).build())
                .avatarUrl(source.avatar()).version(source.revision())
                .announcementsOnly(source.announcements()).terminated(source.terminated())
                .inviteLinkPassword(source.invitePassword());
        if (!source.description().isBlank()) {
            snapshot.description(new Group.GroupAttributeBlob.Builder().descriptionText(source.description()).build());
        }
        if (source.timer() > 0) {
            snapshot.disappearingMessagesTimer(new Group.GroupAttributeBlob.Builder()
                    .disappearingMessagesDuration(source.timer()).build());
        }
        if (!source.access().isEmpty()) {
            var access = source.access();
            snapshot.accessControl(new Group.AccessControl.Builder()
                    .attributes(Group.AccessControl.AccessRequired.fromValue(access.get(0)))
                    .members(Group.AccessControl.AccessRequired.fromValue(access.get(1)))
                    .addFromInviteLink(Group.AccessControl.AccessRequired.fromValue(access.get(2)))
                    .memberLabel(Group.AccessControl.AccessRequired.fromValue(access.get(3))).build());
        }
        var members = new ArrayList<Group.Member>();
        for (var member : source.members()) {
            if (!value.member() && member.aci().equals(self)) continue;
            members.add(new Group.Member.Builder().userId(uuid(member.aci()))
                    .role(member.role() == 2 ? Group.Member.Role.ADMINISTRATOR : Group.Member.Role.DEFAULT)
                    .joinedAtVersion(member.joinedAt()).labelString(member.label())
                    .labelEmoji(member.emoji()).build());
        }
        var pending = source.pending().stream().map(member ->
                new Group.MemberPendingProfileKey.Builder()
                        .member(new Group.Member.Builder().userId(member.id())
                                .role(member.role() == 2 ? Group.Member.Role.ADMINISTRATOR : Group.Member.Role.DEFAULT)
                                .build())
                        .addedByUserId(member.addedBy()).timestamp(member.timestamp()).build()).toList();
        var requesting = source.requesting().stream().map(member ->
                new Group.MemberPendingAdminApproval.Builder().userId(member.id())
                        .timestamp(member.timestamp()).build()).toList();
        var banned = source.banned().stream().map(member ->
                new Group.MemberBanned.Builder().userId(member.id())
                        .timestamp(member.timestamp()).build()).toList();
        snapshot.membersPendingProfileKey(pending).membersPendingAdminApproval(requesting).membersBanned(banned);
        return new Group.Builder().masterKey(ByteString.of(value.masterKey()))
                .snapshot(snapshot.members(members).build()).build();
    }

    private static ChatItem.Builder item(long chat, long peer, long sent, long received, boolean outgoing) {
        var item = new ChatItem.Builder().chatId(chat).authorId(outgoing ? 1 : peer).dateSent(sent);
        if (outgoing) item.outgoing(new ChatItem.OutgoingMessageDetails.Builder().dateReceived(received).build());
        else item.incoming(new ChatItem.IncomingMessageDetails.Builder().dateReceived(received).build());
        return item;
    }
}
