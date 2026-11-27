package org.signalarchiver.viewer.store;

import com.example.signalarchivereader.backup.ModernSnapshotKeys;
import com.signalarchiver.publish.TreeCandidate;
import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.*;
import java.util.function.BooleanSupplier;
import java.util.function.ToLongFunction;
import okio.ByteString;
import org.signal.archive.proto.*;
import org.signalarchiver.viewer.importer.readers.DirectChatNotice;
import org.signalarchiver.viewer.importer.readers.LocalViewOnceMarker;
import org.signalarchiver.viewer.store.VaultModernFrames.MixedProof;
import org.signalarchiver.viewer.store.VaultModernFrames.NativeFrame;
import org.signalarchiver.viewer.store.VaultModernFrames.Proof;

final class RichMergedExport {
    private RichMergedExport() {}

    private static void need(boolean ok, String why) throws IOException {
        if (!ok) throw new ArchiveExportException(
                ArchiveExportException.Reason.UNSUPPORTED_HISTORY, why);
    }

    private static final long MAX_METADATA_BYTES_PER_SOURCE = 16L << 20;
    private static final int MAX_METADATA_ROWS_PER_SOURCE = 16_000;

    private record Place(long id, long peer) {}
    private record Slot(String hash, long size, String mime, String name, MessageAttachment a) {}
    private static final class Source {
        final Proof proof;
        final boolean modern;
        byte[] header;
        Frame account;
        final List<Frame> metadata = new ArrayList<>();
        long metadataBytes;
        final Map<Long,Long> ids = new HashMap<>();
        final Map<Long,Place> chats = new HashMap<>();
        Source(Proof p, boolean m) { proof = p; modern = m; }
        long id(long old) throws IOException {
            Long n = ids.get(old);
            need(n != null, "Unresolved recipient reference");
            return n;
        }
    }

    static TreeCandidate write(Path folder, char[] recoveryKey, VaultModernFrames frames,
            MixedProof proof, VaultStreamMedia media, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        need(proof != null && proof.modern() != null && proof.legacy() != null,
                "Missing mixed archive proof");
        Source m = new Source(proof.modern(), true), l = new Source(proof.legacy(), false);
        byte[] modernId = m.proof.backupId(), legacyId = l.proof.backupId();
        need(l.proof.legacyOwner() != null && m.proof.legacyOwner() == null
                && l.proof.preview() == null && m.proof.preview() == null
                && l.proof.source() != null && m.proof.source() != null
                && !l.proof.source().equals(m.proof.source())
                && modernId != null && modernId.length == 16 && legacyId != null
                && java.security.MessageDigest.isEqual(modernId, legacyId),
                "Archive owner proof mismatch");
        Plan plan = new Plan(cancelled);
        boolean modernFirst = m.proof.source().compareTo(l.proof.source()) < 0;
        try (var spool = frames.openMixedExportSpool(modernFirst)) {
            for (Source source : List.of(m, l)) {
                readMetadata(frames, source, cancelled);
                plan.index(source);
                source.metadata.clear();
            }
            for (Source source : List.of(m, l)) {
                frames.scan(source.proof, cancelled, ref -> {
                    if (ref.ordinal() <= 1) return;
                    Frame frame = Frame.ADAPTER.decode(ref.data());
                    if (frame.chatItem == null) return;
                    need(Frame.ADAPTER.redact(frame).equals(frame), "Unrepresented nested data");
                    need(ref.attachmentRoles() == null, "Unsupported quote attachment routing");
                    ChatItem item = plan.map(source, frame.chatItem, false);
                    List<Slot> itemSlots = slots(source, ref, item, media);
                    String key = item.chatId + ":" + item.authorId + ":" + item.dateSent + ":" + item.sms
                            + ":" + eventType(item);
                    MixedExportSpool.Entry prior = source.modern ? null : spool.match(key);
                    if (prior == null) {
                        spool.append(source.modern, ref, item, key);
                    } else {
                        List<Slot> existing = slots(m, prior.frame(), prior.item(), media);
                        spool.replace(prior, merge(prior.item(), existing, item, itemSlots));
                    }
                });
            }
            byte[] outputId = ModernSnapshotKeys.backupIdForOwner(recoveryKey, l.proof.legacyOwner());
            try {
                return OfflineSnapshot.writeRetained(folder, recoveryKey, outputId, (out, shared, names) -> {
                    plan.check();
                    LocalBackupMain.frame(out, OfflineSnapshot.withMediaRootKey(m.header));
                    LocalBackupMain.frame(out, OfflineSnapshot.normalizeFrameForExport(m.account).encode());
                    for (Frame metadata : plan.meta) {
                        plan.check();
                        LocalBackupMain.frame(out, metadata.encode());
                    }
                    spool.writeInOrder(cancelled, entry -> {
                        Source source = entry.modern() ? m : l;
                        Frame item = new Frame.Builder().chatItem(entry.item()).build();
                        Frame materialized = frames.materialize(source.proof, entry.frame(), item, media,
                                shared, names, cancelled);
                        LocalBackupMain.frame(out, materialized.encode());
                    });
                }, cancelled);
            } finally { Arrays.fill(outputId, (byte) 0); }
        }
    }

    private static void readMetadata(VaultModernFrames frames, Source source, BooleanSupplier cancelled)
            throws IOException, GeneralSecurityException {
        frames.scan(source.proof, cancelled, ref -> {
            if (ref.ordinal() == 0) {
                BackupInfo header = BackupInfo.ADAPTER.decode(ref.data());
                need(header.unknownFields().size() == 0, "Unknown header field");
                source.header = ref.data().clone();
                return;
            }
            Frame frame = Frame.ADAPTER.decode(ref.data());
            if (ref.ordinal() > 1 && frame.chatItem != null) return;
            need(Frame.ADAPTER.redact(frame).equals(frame), "Unrepresented nested data");
            need(ref.attachmentRoles() == null, "Unsupported quote attachment routing");
            if (ref.ordinal() == 1) {
                need(frame.account != null, "Expected account frame");
                var settings = frame.account.accountSettings;
                need(settings == null || settings.defaultChatStyle == null
                        || settings.defaultChatStyle.wallpaperPhoto == null,
                        "Unsupported account wallpaper attachment");
                source.account = frame;
            } else {
                need(frame.recipient != null || frame.chat != null, "Unsupported frame kind");
                source.metadataBytes += ref.data().length;
                need(source.metadata.size() < MAX_METADATA_ROWS_PER_SOURCE
                        && source.metadataBytes <= MAX_METADATA_BYTES_PER_SOURCE,
                        "Merge metadata exceeds the supported row or byte count");
                source.metadata.add(frame);
            }
        });
        need(source.header != null && source.account != null, "Incomplete archive prefix");
    }

    private static final class Plan {
        final BooleanSupplier cancel;
        final List<Frame> meta = new ArrayList<>();
        final Map<String,Long> byKey = new HashMap<>();
        final Map<Long,Character> kind = new HashMap<>();
        final Map<Long,Place> places = new HashMap<>();
        Plan(BooleanSupplier c) { cancel = c; }
        void check() throws IOException { OfflineSnapshot.check(cancel); }
        void index(Source s) throws IOException {
            Set<String> keys = new HashSet<>();
            for (Frame row : s.metadata) {
                check();
                Recipient r = row.recipient;
                if (r == null) continue;
                String k;
                if (r.self != null) k = "S";
                else if (r.contact != null && r.contact.aci != null && r.contact.aci.size()==16)
                    k = "C"+r.contact.aci.hex();
                else if (r.group != null && r.group.masterKey != null && r.group.masterKey.size()==32)
                    k = "G"+r.group.masterKey.hex();
                else throw new IOException("Unsupported recipient identity");
                need(r.id > 0 && keys.add(k), "Ambiguous recipient identity");
                Long id = byKey.get(k);
                if (id == null) {
                    id = (long) byKey.size()+1;
                    byKey.put(k,id); kind.put(id,k.charAt(0));
                    meta.add(row.newBuilder().recipient(r.newBuilder().id(id).build()).build());
                }
                need(s.ids.put(r.id,id)==null, "Repeated recipient number");
            }
            need(keys.contains("S"), "Missing self recipient");
            Set<Long> peers = new HashSet<>();
            for (Frame row : s.metadata) {
                check();
                Chat c = row.chat;
                if (c == null) continue;
                long peer = s.id(c.recipientId);
                need((c.style == null || c.style.wallpaperPhoto == null) && peers.add(peer) && c.id > 0,
                        "Unsupported or ambiguous chat");
                Place place = places.get(peer);
                if (place == null) {
                    place = new Place(places.size()+1L,peer);
                    places.put(peer,place);
                    meta.add(row.newBuilder().chat(c.newBuilder().id(place.id)
                            .recipientId(peer).build()).build());
                }
                need(s.chats.put(c.id,place)==null, "Repeated chat number");
            }
        }
        long person(Source s, long old) throws IOException {
            long id = s.id(old);
            need(kind.get(id) != 'G', "Expected person reference");
            return id;
        }
        ChatItem map(Source s, ChatItem i, boolean revision) throws IOException {
            check();
            Place c = s.chats.get(i.chatId);
            need(c != null && i.pinDetails == null, "Unsupported item reference");
            long a = s.id(i.authorId);
            char who = kind.get(a);
            boolean group = kind.get(c.peer)=='G';
            need(group || who=='S' || a==c.peer, "Author outside direct chat");
            var b = i.newBuilder().chatId(c.id).authorId(a);
            boolean incoming = i.incoming != null;
            boolean outgoing = i.outgoing != null;
            boolean directionless = i.directionless != null;
            need((incoming ? 1 : 0) + (outgoing ? 1 : 0) + (directionless ? 1 : 0) == 1,
                    "Missing or ambiguous item direction");
            if (incoming) {
                need(who=='C', "Invalid incoming author");
            } else if (outgoing) {
                need(who=='S', "Invalid outgoing author");
                List<SendStatus> list = new ArrayList<>();
                Set<Long> seen = new HashSet<>();
                for (SendStatus v : i.outgoing.sendStatus) {
                    long id = person(s,v.recipientId);
                    need((group || id==c.peer) && seen.add(id)
                            && (v.pending!=null || v.sent!=null || v.delivered!=null
                            || v.read!=null || v.viewed!=null || v.skipped!=null || v.failed!=null),
                            "Ambiguous receipt recipient or state");
                    list.add(v.newBuilder().recipientId(id).build());
                }
                b.outgoing(i.outgoing.newBuilder().sendStatus(list).build());
            }
            if (i.standardMessage != null) {
                StandardMessage t = i.standardMessage;
                need(!directionless && t.longText == null && t.linkPreview.isEmpty(),
                        "Unsupported message form");
                List<Reaction> list = new ArrayList<>();
                Set<Long> seen = new HashSet<>();
                for (Reaction v : t.reactions) {
                    long id = person(s,v.authorId);
                    need(seen.add(id), "Ambiguous reaction author");
                    list.add(v.newBuilder().authorId(id).build());
                }
                var sb = t.newBuilder().reactions(list);
                if (t.quote != null) {
                    need(t.quote.attachments.isEmpty(), "Unsupported quote attachment");
                    sb.quote(t.quote.newBuilder().authorId(person(s,t.quote.authorId)).build());
                }
                b.standardMessage(sb.build());
            } else if (i.viewOnceMessage != null) {
                var reactions = new ArrayList<Reaction>();
                for (var value : i.viewOnceMessage.reactions) {
                    reactions.add(value.newBuilder().authorId(person(s, value.authorId)).build());
                }
                b.viewOnceMessage(i.viewOnceMessage.newBuilder().reactions(reactions).build());
                need(!revision && !group && kind.get(c.peer) == 'C'
                                && LocalViewOnceMarker.matches(b.build(), c.peer, byKey.get("S")),
                        "Unsupported view-once marker");
            } else if (i.remoteDeletedMessage != null) {
                need(!revision && !directionless && i.revisions.isEmpty(), "Invalid deleted message");
            } else {
                var u = i.updateMessage;
                need(!revision && u != null && i.revisions.isEmpty(), "Unsupported event kind");
                if (u.groupCall != null) {
                    need(directionless && group && (who!='G' || a==c.peer),
                            "Invalid group call direction or role");
                    var g = u.groupCall;
                    var gb = g.newBuilder();
                    if (g.ringerRecipientId!=null) gb.ringerRecipientId(person(s,g.ringerRecipientId));
                    if (g.startedCallRecipientId!=null)
                        gb.startedCallRecipientId(person(s,g.startedCallRecipientId));
                    b.updateMessage(u.newBuilder().groupCall(gb.build()).build());
                } else if (u.individualCall != null) {
                    var call = u.individualCall;
                    need(!group && call.direction != null, "Unsupported individual call");
                    boolean matches = switch (call.direction) {
                        case INCOMING -> !outgoing && who=='C' && a==c.peer;
                        case OUTGOING -> !incoming && who=='S';
                        default -> false;
                    };
                    need(matches, "Individual call direction or author mismatch");
                } else {
                    need(!group && kind.get(c.peer) == 'C'
                                    && DirectChatNotice.matches(b.build(), c.peer, byKey.get("S")),
                            "Unsupported direct chat update");
                }
            }
            if (revision) need(i.revisions.isEmpty() && i.standardMessage.text!=null
                    && i.standardMessage.attachments.isEmpty(), "Unsupported nested revision");
            List<ChatItem> edits = new ArrayList<>();
            for (ChatItem e : i.revisions) {
                need(e.chatId==i.chatId && e.authorId==i.authorId, "Revision role mismatch");
                edits.add(map(s,e,true));
            }
            return OfflineSnapshot.normalizeCallDirection(b.revisions(edits).build());
        }
    }

    private static String eventType(ChatItem item) {
        if (item.standardMessage != null || item.remoteDeletedMessage != null || item.viewOnceMessage != null)
            return "message";
        var update = item.updateMessage;
        if (update.groupCall != null) return "group-call";
        if (update.individualCall != null) return "individual-call";
        if (update.expirationTimerChange != null) return "timer-change";
        return update.simpleUpdate.type.name();
    }

    private static String digest(Object h) throws IOException {
        String v = h instanceof ByteString bs ? bs.hex()
                : h instanceof byte[] raw ? ByteString.of(raw).hex() : h instanceof String s ? s : "";
        need(v.matches("[0-9a-fA-F]{64}"), "Missing staged digest");
        return v.toLowerCase(Locale.ROOT);
    }
    private static List<Slot> slots(Source s, NativeFrame ref, ChatItem i, VaultStreamMedia media)
            throws IOException, GeneralSecurityException {
        List<MessageAttachment> aa = i.standardMessage==null ? List.of() : i.standardMessage.attachments;
        int n = aa.size(), declared = ref.attachmentCount();
        if (!s.modern && n==0) n=declared;
        need(declared>=0 && (s.modern || declared==0 || declared==n)
                && (n==0 || i.standardMessage!=null), "Inconsistent media slots");
        var rec = media.findBySource(s.proof.source(),
                s.modern ? "modern:"+ref.ordinal() : ref.record());
        List<VaultStreamMedia.Item> items = rec==null ? List.of() : rec.items();
        List<Slot> slots = new ArrayList<>();
        int j=0;
        for (int k=0;k<n;k++) {
            MessageAttachment a = aa.isEmpty() ? null : aa.get(k);
            FilePointer p = a==null ? null : a.pointer;
            if (p!=null && OfflineSnapshot.unavailable(p)) {
                slots.add(new Slot(null,0,null,null,a)); continue;
            }
            need(j<items.size(), "Missing staged attachment");
            var x = items.get(j++);
            String hash = digest(x.sha256());
            need(x.size()>=0, "Invalid staged length");
            if (p!=null || s.modern) {
                need(p!=null && p.locatorInfo!=null, "Missing available locator");
                var loc = p.locatorInfo;
                need(loc.localKey!=null && loc.localKey.size()!=0 && loc.plaintextHash!=null
                        && hash.equals(loc.plaintextHash.hex())
                        && Integer.toUnsignedLong(loc.size)==x.size(), "Staged media proof mismatch");
            }
            slots.add(new Slot(hash,x.size(),x.mime(),x.name(),a));
        }
        need(j==items.size(), "Unbound staged attachment");
        return slots;
    }

    private static <T> List<T> union(List<T> modern, List<T> old, ToLongFunction<T> id)
            throws IOException {
        Map<Long,T> m = new LinkedHashMap<>();
        for (T v : modern) m.put(id.applyAsLong(v),v);
        for (T v : old) {
            T first = m.putIfAbsent(id.applyAsLong(v),v);
            need(first==null || first.equals(v), "Conflicting per-person metadata");
        }
        return new ArrayList<>(m.values());
    }
    private static long earliest(long a,long b) {
        return a==0 ? b : b==0 ? a : Math.min(a,b);
    }
    private static ChatItem merge(ChatItem x, List<Slot> currentSlots, ChatItem y, List<Slot> oldSlots)
            throws IOException {
        need(currentSlots.size()==oldSlots.size(), "Conflicting attachment count");
        for (int i=0;i<currentSlots.size();i++) {
            Slot current=currentSlots.get(i), old=oldSlots.get(i);
            need(Objects.equals(current.hash,old.hash) && current.size==old.size
                    && Objects.equals(current.mime,old.mime) && Objects.equals(current.name,old.name),
                    "Conflicting attachment evidence");
            if (old.a!=null) {
                need(current.a!=null && current.a.newBuilder().pointer(null).build()
                        .equals(old.a.newBuilder().pointer(null).build()), "Conflicting attachment flags");
                if (old.a.pointer!=null)
                    need(current.a.pointer!=null && current.a.pointer.newBuilder().locatorInfo(null).build()
                            .equals(old.a.pointer.newBuilder().locatorInfo(null).build()),
                            "Conflicting attachment metadata");
            }
        }
        need((x.remoteDeletedMessage == null) == (y.remoteDeletedMessage == null),
                "Message conflicts with a deletion");
        need((x.viewOnceMessage == null) == (y.viewOnceMessage == null),
                "Message conflicts with a view-once marker");
        var a=x.newBuilder(); var b=y.newBuilder();
        if (x.standardMessage!=null) {
            var m=x.standardMessage; var l=y.standardMessage;
            need(m.quote==null || l.quote==null || m.quote.equals(l.quote), "Conflicting quote");
            Quote q=m.quote!=null ? m.quote : l.quote;
            var rs=union(m.reactions,l.reactions,v->v.authorId);
            a.standardMessage(m.newBuilder().quote(q).reactions(rs).build());
            b.standardMessage(l.newBuilder().quote(q).reactions(rs).attachments(m.attachments).build());
        }
        if (x.outgoing!=null && y.outgoing!=null) {
            var rs=union(x.outgoing.sendStatus,y.outgoing.sendStatus,v->v.recipientId);
            long t=earliest(x.outgoing.dateReceived,y.outgoing.dateReceived);
            a.outgoing(x.outgoing.newBuilder().dateReceived(t).sendStatus(rs).build());
            b.outgoing(y.outgoing.newBuilder().dateReceived(t).sendStatus(rs).build());
        }
        if (x.incoming!=null && y.incoming!=null) {
            long t=earliest(x.incoming.dateReceived,y.incoming.dateReceived);
            a.incoming(x.incoming.newBuilder().dateReceived(t).build());
            b.incoming(y.incoming.newBuilder().dateReceived(t).build());
        }
        if (x.revisions.isEmpty()) a.revisions(y.revisions);
        if (y.revisions.isEmpty()) b.revisions(x.revisions);
        ChatItem result=a.build();
        need(result.equals(b.build()), "Contradictory event payload or accessory data");
        return result;
    }
}
