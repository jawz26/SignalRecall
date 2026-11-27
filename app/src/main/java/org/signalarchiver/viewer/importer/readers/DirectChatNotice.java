package org.signalarchiver.viewer.importer.readers;

import org.signal.archive.proto.ChatItem;

/** Direct-chat notices with no extra recipient or media references. */
public final class DirectChatNotice {
    private DirectChatNotice() {}

    public static boolean matches(ChatItem item, long peer, long self) {
        var update = item.updateMessage;
        if (update == null || item.directionless == null || item.sms || item.expireStartDate != null
                || item.expiresInMs != null || item.pinDetails != null || !item.revisions.isEmpty()
                || item.unknownFields().size() != 0 || item.directionless.unknownFields().size() != 0
                || update.unknownFields().size() != 0 || peer == self) return false;
        if (update.expirationTimerChange != null) {
            return (item.authorId == self || item.authorId == peer)
                    && update.expirationTimerChange.unknownFields().size() == 0
                    && update.expirationTimerChange.expiresInMs >= 0;
        }
        if (update.simpleUpdate == null || update.simpleUpdate.type == null
                || update.simpleUpdate.unknownFields().size() != 0) return false;
        return switch (update.simpleUpdate.type) {
            case IDENTITY_UPDATE, IDENTITY_VERIFIED, IDENTITY_DEFAULT -> item.authorId == peer;
            case MESSAGE_REQUEST_ACCEPTED -> item.authorId == self;
            default -> false;
        };
    }
}