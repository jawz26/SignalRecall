package org.signalarchiver.viewer.importer.readers;

import java.util.HashSet;
import org.signal.archive.proto.ChatItem;

/** View-once events in a local export retain the marker and reactions. */
public final class LocalViewOnceMarker {
    private LocalViewOnceMarker() {}

    public static boolean matches(ChatItem item, long peer, long self) {
        var marker = item.viewOnceMessage;
        if (marker == null || marker.attachment != null || marker.unknownFields().size() != 0
                || item.unknownFields().size() != 0 || item.directionless != null || peer == self
                || item.sms || item.pinDetails != null || item.expiresInMs != null
                || item.expireStartDate != null || !item.revisions.isEmpty()) return false;
        if (!(item.authorId == peer && item.incoming != null && item.outgoing == null
                    && item.incoming.unknownFields().size() == 0)
                && !(item.authorId == self && item.outgoing != null && item.incoming == null
                    && item.outgoing.unknownFields().size() == 0)) return false;
        var authors = new HashSet<Long>();
        for (var reaction : marker.reactions) {
            if ((reaction.authorId != peer && reaction.authorId != self)
                    || reaction.unknownFields().size() != 0 || reaction.emoji.isBlank()
                    || reaction.sentTimestamp < 0 || reaction.sortOrder < 0 || !authors.add(reaction.authorId)) {
                return false;
            }
        }
        return true;
    }
}