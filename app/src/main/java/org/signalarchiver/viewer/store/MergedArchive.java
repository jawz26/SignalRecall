package org.signalarchiver.viewer.store;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.signalarchiver.viewer.importer.ImportModel;

final class MergedArchive {

    static final int MAX_SOURCES = 32;
    static final int MAX_TOTAL_ROWS = 20_000;
    static final long MAX_SOURCE_MEDIA_BYTES = 8L << 20;

    private static final Pattern ACI = Pattern.compile(
            "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$");
    private static final Pattern LEGACY_EVIDENCE = Pattern.compile(
            "^id=(-?[0-9]+)(?:,aci=([^,]+))?$");
    private static final Pattern MODERN_PEER = Pattern.compile(
            "^recipient:(-?[0-9]+)(?:,aci=([^,]+))?$");
    private static final Pattern MODERN_SELF = Pattern.compile(
            "^self:source:([0-9a-f]{64}):recipient:([0-9]+)$");

    public record Source(VaultSourcePublisher.Batch batch, String accountBinding,
                         String legacySelfAci, Map<String, String> displayNames) {
        public Source {
            Objects.requireNonNull(batch, "batch");
            displayNames = displayNames == null
                    ? Collections.emptyMap()
                    : Collections.unmodifiableMap(new LinkedHashMap<>(displayNames));
        }

        public Source(VaultSourcePublisher.Batch batch, String accountBinding, String legacySelfAci) {
            this(batch, accountBinding, legacySelfAci, null);
        }
    }

    public record Conversation(String id, String title, List<Item> items) {
        public Conversation {
            Objects.requireNonNull(id, "id");
            Objects.requireNonNull(title, "title");
            if (items == null) throw new IllegalArgumentException("items");
            List<Item> copy = new ArrayList<>(items);
            for (Item item : copy) Objects.requireNonNull(item, "items element");
            items = Collections.unmodifiableList(copy);
        }
    }

    public record AttachmentLocator(String sourceFormat, String sourceDigest,
                                    String chatId, String messageId) {
        public AttachmentLocator {
            Objects.requireNonNull(sourceFormat, "sourceFormat");
            Objects.requireNonNull(sourceDigest, "sourceDigest");
            Objects.requireNonNull(chatId, "chatId");
            Objects.requireNonNull(messageId, "messageId");
        }
    }

    public record Item(String id, String body, long timestampMillis, String sender,
                       int sourceCount, int mediaBytes, Boolean outgoing,
                       AttachmentLocator attachmentLocator, String displaySender) {
        public Item(String id, String body, long timestampMillis, String sender,
                    int sourceCount, int mediaBytes) {
            this(id, body, timestampMillis, sender, sourceCount, mediaBytes, null, null, null);
        }

        public Item {
            Objects.requireNonNull(id, "id");
            if (sourceCount < 1) throw new IllegalArgumentException("sourceCount");
            if (mediaBytes < 0) throw new IllegalArgumentException("mediaBytes");
        }
    }

    record ExportOrigin(VaultSourcePublisher.Row row, String sourceBinding, String sourceDigest,
                        String accountKey, String selfAci, String peerAci, boolean outgoing,
                        boolean legacy, boolean modern, String canonicalHex,
                        long receivedMillis) {
        ExportOrigin {
            Objects.requireNonNull(row, "row");
            Objects.requireNonNull(sourceDigest, "sourceDigest");
        }
    }

    record ExportItem(String conversationId, String id, String canonicalHex, String body,
                      long timestampMillis, String sender, String accountKey, String peerAci,
                      int sourceCount, int mediaBytes, List<ExportOrigin> origins) {
        ExportItem {
            Objects.requireNonNull(conversationId, "conversationId");
            Objects.requireNonNull(id, "id");
            Objects.requireNonNull(sender, "sender");
            if (origins == null) throw new IllegalArgumentException("origins");
            List<ExportOrigin> copy = new ArrayList<>(origins);
            for (ExportOrigin origin : copy) Objects.requireNonNull(origin, "origins element");
            origins = Collections.unmodifiableList(copy);
        }
    }

    private MergedArchive() {}

    public static List<Conversation> build(List<Source> sources) throws IOException {
        return toConversations(mergeRecords(sources), sourceInfoByDigest(sources));
    }

    static List<ExportItem> exportItems(List<Source> sources) throws IOException {
        List<ItemRecord> records = mergeRecords(sources, true);
        List<ExportItem> out = new ArrayList<>();
        String account = null;
        String peer = null;
        for (GroupedRecords group : groupRecords(records)) {
            for (ItemRecord record : group.records()) {
                if (!isWriterEligible(record)) {
                    throw new ArchiveExportException(ArchiveExportException.Reason.UNSUPPORTED_HISTORY);
                }
                if (account == null) {
                    account = record.accountKey;
                    peer = record.peerAci;
                } else if (!account.equals(record.accountKey)
                        || !peer.equals(record.peerAci)) {
                    throw new ArchiveExportException(ArchiveExportException.Reason.UNSUPPORTED_HISTORY);
                }
                out.add(exportItem(group.id(), record));
            }
        }
        return Collections.unmodifiableList(out);
    }

    private static List<ItemRecord> mergeRecords(List<Source> sources) throws IOException {
        return mergeRecords(sources, false);
    }

    private static List<ItemRecord> mergeRecords(List<Source> sources, boolean exporting) throws IOException {
        Objects.requireNonNull(sources, "sources");
        if (sources.size() > MAX_SOURCES) throw new IOException("Too many sources");
        int total = 0;
        Set<String> seen = new HashSet<>();
        for (Source s : sources) {
            Objects.requireNonNull(s, "source");
            if (!seen.add(s.batch().digest())) throw new IOException("Duplicate source batch");
            total += s.batch().rows().size();
        }
        if (total > MAX_TOTAL_ROWS) throw new IOException("Too many rows");

        Map<String, Set<String>> legacyAcisByBinding = new HashMap<>();
        Map<String, Integer> legacySourceCounts = new HashMap<>();
        Set<String> invalidLegacyBindings = new HashSet<>();
        Set<String> modernBindings = new HashSet<>();
        for (Source s : sources) {
            String binding = s.accountBinding();
            if (binding == null || binding.isEmpty()) continue;
            String format = s.batch().format();
            if (VaultSourcePublisher.LEGACY_BACKUP.equals(format)) {
                legacySourceCounts.merge(binding, 1, Integer::sum);
                String aci = s.legacySelfAci();
                if (aci != null && ACI.matcher(aci).matches()) {
                    legacyAcisByBinding
                        .computeIfAbsent(binding, k -> new LinkedHashSet<>()).add(aci);
                } else {
                    invalidLegacyBindings.add(binding);
                }
            } else if (VaultSourcePublisher.MODERN_ONDEVICE_BACKUP.equals(format)) {
                modernBindings.add(binding);
            }
        }
        Map<String, String> resolved = new HashMap<>();
        for (Map.Entry<String, Set<String>> e : legacyAcisByBinding.entrySet()) {
            String binding = e.getKey();
            int legacyCount = legacySourceCounts.getOrDefault(binding, 0);
            boolean verifiedLegacy = (legacyCount >= 2 || (exporting && sources.size() == 1 && legacyCount == 1))
                    && !invalidLegacyBindings.contains(binding);
            if (e.getValue().size() == 1 && (modernBindings.contains(binding) || verifiedLegacy)) {
                resolved.put(binding, e.getValue().iterator().next());
            }
        }

        List<Context> contexts = new ArrayList<>(sources.size());
        for (Source s : sources) {
            Context ctx = new Context(s);
            String format = s.batch().format();
            ctx.isLegacy = VaultSourcePublisher.LEGACY_BACKUP.equals(format);
            ctx.isModern = VaultSourcePublisher.MODERN_ONDEVICE_BACKUP.equals(format);
            String binding = s.accountBinding();
            String resolvedAci = binding == null || binding.isEmpty() ? null : resolved.get(binding);
            if (ctx.isLegacy) {
                String aci = s.legacySelfAci();
                if (aci != null && ACI.matcher(aci).matches()) ctx.selfAci = aci;
                if (resolvedAci != null && resolvedAci.equals(ctx.selfAci)) ctx.accountKey = binding;
            } else if (ctx.isModern && resolvedAci != null) {
                ctx.selfAci = resolvedAci;
                ctx.accountKey = binding;
            }
            contexts.add(ctx);
        }

        List<Candidate> all = new ArrayList<>(total);
        for (Context ctx : contexts) {
            long media = 0;
            for (VaultSourcePublisher.Row row : ctx.source.batch().rows()) {
                media += row.media();
                if (media > MAX_SOURCE_MEDIA_BYTES) throw new IOException("Per-source media bound exceeded");
                all.add(resolve(ctx, row));
            }
        }

        Map<String, Map<String, Set<String>>> chatIds = new HashMap<>();
        for (Candidate c : all) {
            if (c.peerAci == null) continue;
            chatIds.computeIfAbsent(c.context.source.batch().digest(), k -> new HashMap<>())
                .computeIfAbsent(c.peerAci, k -> new LinkedHashSet<>())
                .add(c.row.conversationId());
        }
        for (Candidate c : all) {
            if (c.peerAci == null) continue;
            Set<String> chats = chatIds.get(c.context.source.batch().digest()).get(c.peerAci);
            c.ambiguous = chats != null && chats.size() > 1;
        }

        Map<String, List<Candidate>> groups = new LinkedHashMap<>();
        List<Candidate> isolated = new ArrayList<>();
        for (Candidate c : all) {
            if (c.canonicalBytes == null || c.ambiguous) isolated.add(c);
            else groups.computeIfAbsent(hex(c.canonicalBytes), k -> new ArrayList<>()).add(c);
        }
        List<ItemRecord> items = new ArrayList<>();
        for (List<Candidate> group : groups.values()) {
            boolean hasLegacy = false, dup = false;
            Map<String, Integer> perSource = new HashMap<>();
            for (Candidate c : group) {
                if (c.context.isLegacy) hasLegacy = true;
                String d = c.context.source.batch().digest();
                Integer prior = perSource.get(d);
                int next = prior == null ? 1 : prior + 1;
                perSource.put(d, next);
                if (next > 1) dup = true;
            }
            if (dup || !hasLegacy || perSource.size() < 2) isolated.addAll(group);
            else items.add(mergedItem(group));
        }
        for (Candidate c : isolated) items.add(soloItem(c));
        return items;
    }

    private static Candidate resolve(Context ctx, VaultSourcePublisher.Row row) {
        Candidate c = new Candidate();
        c.context = ctx;
        c.row = row;
        c.fallbackId = sha256Hex((ctx.source.batch().digest() + "\u0000"
            + row.sourceRecordId()).getBytes(StandardCharsets.UTF_8));
        if (ctx.selfAci == null) return c;
        PeerResult pr = parsePeer(ctx, row);
        if (pr == null) return c;
        c.selfAci = ctx.selfAci;
        c.peerAci = pr.peerAci;
        c.outgoing = pr.outgoing;
        try {
            String cKey = ctx.source.batch().digest() + ":" + row.conversationId();
            ImportModel.Conversation chat = new ImportModel.Conversation(
                cKey, ctx.accountKey, participants(ctx.selfAci, pr.peerAci), Boolean.FALSE,
                "aci:" + pr.peerAci, "aci:" + pr.peerAci);
            byte[] att = row.attachment();
            ImportModel.AttachmentIdentity fingerprint = att == null ? null
                : new ImportModel.AttachmentIdentity(
                    cKey + ":" + row.sourceRecordId(), sha256Hex(att),
                    (long) att.length, row.attachmentMime());
            List<ImportModel.AttachmentIdentity> fingerprints;
            if (fingerprint != null) {
                fingerprints = Collections.singletonList(fingerprint);
            } else if (row.attachmentsKnownEmpty()) {
                fingerprints = List.of();
            } else {
                fingerprints = null;
            }
            String contentDigest = sha256Hex((ctx.accountKey + "\u0000" + pr.peerAci
                + "\u0000" + row.sentMillis() + "\u0000" + (row.body() == null ? "" : row.body())
                + "\u0000" + (fingerprint == null || fingerprint.contentHash == null ? "" : fingerprint.contentHash)
                ).getBytes(StandardCharsets.UTF_8));
            ImportModel.Message message = new ImportModel.Message(
                cKey, ctx.source.batch().digest() + ":" + row.sourceRecordId(),
                ctx.accountKey, pr.outgoing ? ctx.selfAci : pr.peerAci,
                new ImportModel.ConversationEvidence("aci:" + pr.peerAci, null, Boolean.FALSE),
                Long.valueOf(row.sentMillis()), Boolean.valueOf(pr.outgoing),
                ImportModel.MessageKind.TEXT, row.body(), fingerprints,
                null, null, contentDigest);
            c.canonicalBytes = MergeRules.canonicalCandidateBytes(chat, message);
        } catch (RuntimeException e) {
            c.canonicalBytes = null;
        }
        return c;
    }

    private static PeerResult parsePeer(Context ctx, VaultSourcePublisher.Row row) {
        if (ctx.isLegacy) return parseLegacy(ctx, row);
        if (ctx.isModern) return parseModern(ctx, row);
        return null;
    }

    private static PeerResult parseLegacy(Context ctx, VaultSourcePublisher.Row row) {
        String[] s = legacyEvidence(row.senderEvidence());
        String[] r = legacyEvidence(row.recipientEvidence());
        if (s == null || r == null) return null;
        String sa = s[1], ra = r[1];
        boolean senderSelf = sa != null && sa.equals(ctx.selfAci);
        boolean recipientSelf = ra != null && ra.equals(ctx.selfAci);
        if (senderSelf && !recipientSelf) return ra == null ? null : new PeerResult(ra, true);
        if (recipientSelf && !senderSelf) return sa == null ? null : new PeerResult(sa, false);
        return null;
    }

    private static PeerResult parseModern(Context ctx, VaultSourcePublisher.Row row) {
        return parseModern(ctx.source.batch().digest(), row);
    }

    private static PeerResult parseModern(String sourceDigest, VaultSourcePublisher.Row row) {
        ModernEvidence s = modernEvidence(row.senderEvidence(), sourceDigest);
        ModernEvidence r = modernEvidence(row.recipientEvidence(), sourceDigest);
        if (s == null || r == null) return null;
        if (s.isSelf && !r.isSelf) return r.aci == null ? null : new PeerResult(r.aci, true);
        if (r.isSelf && !s.isSelf) return s.aci == null ? null : new PeerResult(s.aci, false);
        return null;
    }

    private static String[] legacyEvidence(String raw) {
        if (raw == null) return null;
        Matcher m = LEGACY_EVIDENCE.matcher(raw);
        if (!m.matches()) return null;
        String aci = m.group(2);
        if (aci != null && !ACI.matcher(aci).matches()) return null;
        return new String[] { m.group(1), aci };
    }

    private static ModernEvidence modernEvidence(String raw, String digest) {
        if (raw == null) return null;
        Matcher self = MODERN_SELF.matcher(raw);
        if (self.matches()) {
            return self.group(1).equals(digest) ? new ModernEvidence(null, true) : null;
        }
        Matcher peer = MODERN_PEER.matcher(raw);
        if (!peer.matches()) return null;
        String aci = peer.group(2);
        if (aci != null && !ACI.matcher(aci).matches()) return null;
        return new ModernEvidence(aci, false);
    }

    private static List<String> participants(String selfAci, String peerAci) {
        List<String> list = new ArrayList<>(2);
        list.add("aci:" + selfAci);
        list.add("aci:" + peerAci);
        Collections.sort(list);
        return list;
    }

    private static ItemRecord mergedItem(List<Candidate> group) {
        List<Candidate> sorted = new ArrayList<>(group);
        Collections.sort(sorted, (a, b) -> {
            int cmp = a.context.source.batch().digest().compareTo(b.context.source.batch().digest());
            return cmp != 0 ? cmp : a.row.sourceRecordId().compareTo(b.row.sourceRecordId());
        });
        Candidate first = sorted.get(0);
        Set<String> digests = new HashSet<>();
        int media = 0;
        long ts = Long.MAX_VALUE;
        for (Candidate c : group) {
            digests.add(c.context.source.batch().digest());
            int m = c.row.media();
            if (m > media) media = m;
            long rt = receiveTime(c.row);
            if (rt < ts) ts = rt;
        }
        List<Member> members = new ArrayList<>(sorted.size());
        for (Candidate c : sorted) members.add(member(c));
        String sender = first.outgoing ? "aci:" + first.selfAci : "aci:" + first.peerAci;
        return new ItemRecord("m:" + hex(first.canonicalBytes), first.row.body(), ts, sender,
            first.peerAci, first.context.accountKey, digests.size(), media,
            first.context.source.batch().digest(), first.row.conversationId(), true, members);
    }

    private static ItemRecord soloItem(Candidate c) {
        String sender;
        if (c.selfAci != null && c.peerAci != null) {
            sender = c.outgoing ? "aci:" + c.selfAci : "aci:" + c.peerAci;
        } else {
            String raw = c.row.senderEvidence();
            sender = raw == null ? "unknown" : raw;
        }
        return new ItemRecord("m:" + c.fallbackId, c.row.body(), receiveTime(c.row), sender,
            c.peerAci, c.context.accountKey, 1, c.row.media(),
            c.context.source.batch().digest(), c.row.conversationId(), false,
            Collections.singletonList(member(c)));
    }

    private static Member member(Candidate c) {
        return new Member(c.row, c.context.source.accountBinding(),
            c.context.source.batch().digest(), c.context.accountKey, c.selfAci, c.peerAci,
            c.outgoing, c.context.isLegacy, c.context.isModern, c.ambiguous,
            c.canonicalBytes == null ? null : hex(c.canonicalBytes), receiveTime(c.row),
            c.context.source.batch().format());
    }

    private static boolean isWriterEligible(ItemRecord record) {
        if (record.members.isEmpty()) return false;

        boolean shared = record.members.size() > 1;
        String account = null;
        String self = null;
        String peer = null;
        String canonical = null;
        for (Member m : record.members) {
            if (m.ambiguous()) return false;
            if (m.accountKey() == null || m.selfAci() == null || m.peerAci() == null) return false;
            if (m.receivedMillis() < 0 || m.receivedMillis() == Long.MAX_VALUE) return false;
            if (shared && m.canonicalHex() == null) return false;
            if (account == null) account = m.accountKey();
            else if (!account.equals(m.accountKey())) return false;
            if (self == null) self = m.selfAci();
            else if (!self.equals(m.selfAci())) return false;
            if (peer == null) peer = m.peerAci();
            else if (!peer.equals(m.peerAci())) return false;
            if (m.canonicalHex() != null) {
                if (canonical == null) canonical = m.canonicalHex();
                else if (!canonical.equals(m.canonicalHex())) return false;
            }
        }

        if (shared) {
            if (canonical == null) return false;
        } else {
            Member only = record.members.get(0);
            if (only.canonicalHex() == null) {
                if (record.mediaBytes != 0 || record.body == null) return false;
                if (record.sourceCount != 1) return false;
            }
        }

        return account != null && account.equals(record.accountKey)
            && peer != null && peer.equals(record.peerAci);
    }

    private static ExportItem exportItem(String conversationId, ItemRecord record) {
        List<ExportOrigin> origins = new ArrayList<>(record.members.size());
        for (Member m : record.members) {
            origins.add(new ExportOrigin(m.row(), m.sourceBinding(), m.sourceDigest(),
                m.accountKey(), m.selfAci(), m.peerAci(), m.outgoing(), m.legacy(), m.modern(),
                m.canonicalHex(), m.receivedMillis()));
        }
        String canonicalHex = record.members.isEmpty()
            ? null : record.members.get(0).canonicalHex();
        return new ExportItem(conversationId, record.id, canonicalHex, record.body,
            record.timestamp, record.sender, record.accountKey, record.peerAci,
            record.sourceCount, record.mediaBytes, origins);
    }

    private static long receiveTime(VaultSourcePublisher.Row row) {
        long r = row.receivedMillis();
        return r > 0 ? r : row.sentMillis();
    }

    private static List<GroupedRecords> groupRecords(List<ItemRecord> items) {
        Map<String, List<ItemRecord>> resolved = new LinkedHashMap<>();
        Map<String, List<ItemRecord>> isolated = new LinkedHashMap<>();
        Map<String, String> titles = new HashMap<>();
        for (ItemRecord item : items) {
            String key;
            String title;
            if (item.accountKey != null && item.peerAci != null) {
                key = "R:" + item.accountKey + "\u0000" + item.peerAci;
                title = "aci:" + item.peerAci;
            } else {
                key = "I:" + item.sourceDigest + "\u0000" + item.chatId;
                title = "unresolved / " + item.chatId;
            }
            titles.put(key, title);
            (key.charAt(0) == 'R' ? resolved : isolated)
                .computeIfAbsent(key, k -> new ArrayList<>()).add(item);
        }
        List<GroupedRecords> out = new ArrayList<>();
        for (Map.Entry<String, List<ItemRecord>> e : resolved.entrySet()) {
            String id = "c:" + sha256Hex(e.getKey().substring(2).getBytes(StandardCharsets.UTF_8));
            out.add(new GroupedRecords(id, titles.get(e.getKey()), sortedRecords(e.getValue())));
        }
        for (Map.Entry<String, List<ItemRecord>> e : isolated.entrySet()) {
            String id = "c:" + sha256Hex(e.getKey().getBytes(StandardCharsets.UTF_8));
            out.add(new GroupedRecords(id, titles.get(e.getKey()), sortedRecords(e.getValue())));
        }
        Collections.sort(out, (a, b) -> {
            long ta = a.records().isEmpty() ? Long.MAX_VALUE : a.records().get(0).timestamp;
            long tb = b.records().isEmpty() ? Long.MAX_VALUE : b.records().get(0).timestamp;
            int cmp = Long.compare(ta, tb);
            return cmp != 0 ? cmp : a.id().compareTo(b.id());
        });
        return out;
    }

    private static List<ItemRecord> sortedRecords(List<ItemRecord> records) {
        List<ItemRecord> sorted = new ArrayList<>(records);
        Collections.sort(sorted, (a, b) -> {
            int cmp = Long.compare(a.timestamp, b.timestamp);
            if (cmp != 0) return cmp;
            cmp = a.id.compareTo(b.id);
            if (cmp != 0) return cmp;
            return Integer.compare(b.sourceCount, a.sourceCount);
        });
        return Collections.unmodifiableList(sorted);
    }

    private static List<Conversation> toConversations(
            List<ItemRecord> items, Map<String, SourceInfo> sourceInfo) {
        List<Conversation> out = new ArrayList<>();
        for (GroupedRecords group : groupRecords(items)) {
            List<ItemRecord> rows = group.records();
            String title = null;
            if (!rows.isEmpty()) {
                ItemRecord first = rows.get(0);
                if (first.accountKey != null && first.peerAci != null) {
                    title = resolveTitle(first.accountKey, first.peerAci, rows, sourceInfo);
                } else {
                    SourceInfo info = sourceInfo.get(first.sourceDigest);
                    if (info != null && Legacy298Display.localNames(info.displayNames())) {
                        title = info.displayNames().get("v298:" + first.chatId);
                        if (title == null) {
                            title = first.chatId.startsWith("thread:")
                                    ? "Conversation " + first.chatId.substring("thread:".length()) : "Untitled chat";
                        }
                    } else {
                        title = resolveIsolatedTitle(first.chatId, rows, sourceInfo);
                    }
                }
            }
            if (title == null || title.isBlank()) {
                title = group.title();
            }
            List<Item> converted = new ArrayList<>(rows.size());
            for (ItemRecord r : rows) {
                SourceInfo info = sourceInfo.get(r.sourceDigest);
                if (info != null && Legacy298Display.localNames(info.displayNames())) {
                    String sender = Legacy298Display.senderName(r.sender, info.displayNames());
                    Boolean outgoing = Legacy298Display.direction(r.sender);
                    String label = Boolean.FALSE.equals(outgoing)
                            ? Objects.requireNonNullElse(sender, "Incoming") : null;
                    converted.add(new Item(r.id, r.body, r.timestamp, sender, r.sourceCount,
                            r.mediaBytes, outgoing, attachmentLocator(r), label));
                } else {
                    converted.add(new Item(r.id, r.body, r.timestamp, r.sender,
                            r.sourceCount, r.mediaBytes, resolvedDirection(r.members), attachmentLocator(r), null));
                }
            }
            out.add(new Conversation(group.id(), title, converted));
        }
        return Collections.unmodifiableList(out);
    }

    private record SourceInfo(Map<String, String> displayNames, String accountBinding) {
        SourceInfo {
            displayNames = displayNames == null ? Collections.emptyMap() : displayNames;
        }
    }

    private static Map<String, SourceInfo> sourceInfoByDigest(List<Source> sources) {
        Map<String, SourceInfo> out = new LinkedHashMap<>();
        for (Source source : sources) {
            out.put(source.batch().digest(),
                    new SourceInfo(source.displayNames(), source.accountBinding()));
        }
        return Collections.unmodifiableMap(out);
    }

    private static String resolveTitle(String accountKey, String peerAci,
            List<ItemRecord> records, Map<String, SourceInfo> sourceInfo) {
        String bestName = null;
        long bestMillis = Long.MIN_VALUE;
        String bestDigest = null;
        for (ItemRecord record : records) {
            for (Member member : record.members) {
                if (member.ambiguous()) continue;
                if (member.peerAci() == null || !member.peerAci().equals(peerAci)) continue;
                if (accountKey == null || member.accountKey() == null
                        || !member.accountKey().equals(accountKey)) continue;
                String digest = member.sourceDigest();
                if (digest == null) continue;
                SourceInfo info = sourceInfo.get(digest);
                if (info == null) continue;
                String name = info.displayNames().get(peerAci);
                if (name == null || name.trim().isEmpty()) continue;
                long millis = memberTime(member);
                if (bestName == null || millis > bestMillis
                        || (millis == bestMillis && digest.compareTo(bestDigest) < 0)) {
                    bestName = name;
                    bestMillis = millis;
                    bestDigest = digest;
                }
            }
        }
        return bestName == null ? "aci:" + peerAci : bestName;
    }

    private static String resolveIsolatedTitle(String chatId, List<ItemRecord> records,
            Map<String, SourceInfo> sourceInfo) {
        String sourceDigest = records.isEmpty() ? null : records.get(0).sourceDigest;
        if (sourceDigest == null) return "unresolved / " + chatId;
        for (ItemRecord record : records) {
            if (!sourceDigest.equals(record.sourceDigest)) return "unresolved / " + chatId;
        }
        SourceInfo info = sourceInfo.get(sourceDigest);
        if (info == null || info.accountBinding() == null) return "unresolved / " + chatId;
        String singleAci = null;
        for (ItemRecord record : records) {
            for (Member member : record.members) {
                if (!sourceDigest.equals(member.sourceDigest())) continue;
                PeerResult peer = displayPeer(member);
                if (peer == null || peer.peerAci == null) {
                    return "unresolved / " + chatId;
                }
                if (singleAci == null) singleAci = peer.peerAci;
                else if (!singleAci.equals(peer.peerAci)) return "unresolved / " + chatId;
            }
        }
        if (singleAci == null) return "unresolved / " + chatId;
        String name = info.displayNames().get(singleAci);
        if (name == null || name.trim().isEmpty()) return "unresolved / " + chatId;
        return name;
    }

    private static long memberTime(Member member) {
        long received = member.receivedMillis();
        return received > 0 ? received : member.row().sentMillis();
    }

    private static Boolean resolvedDirection(List<Member> members) {
        Boolean result = null;
        for (Member member : members) {
            Boolean direction = memberDirection(member);
            if (direction == null) return null;
            if (result == null) result = direction;
            else if (!result.equals(direction)) return null;
        }
        return result;
    }

    private static PeerResult displayPeer(Member member) {
        if (member == null || member.ambiguous()) return null;
        if (member.peerAci() != null
                && (member.selfAci() != null || member.modern())) {
            return new PeerResult(member.peerAci(), member.outgoing());
        }
        if (member.modern()
                && member.selfAci() == null
                && member.peerAci() == null
                && member.sourceBinding() != null
                && member.sourceDigest() != null
                && member.row() != null) {
            PeerResult parsed = parseModern(member.sourceDigest(), member.row());
            return parsed == null || parsed.peerAci == null ? null : parsed;
        }
        return null;
    }

    private static Boolean memberDirection(Member member) {
        PeerResult peer = displayPeer(member);
        if (peer == null) return null;
        if (member.selfAci() != null) {
            return Boolean.valueOf(peer.outgoing);
        }
        // parseModern infers direction from the verified self token; expose it only
        // when a peer proof was retained. Legacy without a self ACI stays null.
        if (member.modern()) {
            return Boolean.valueOf(peer.outgoing);
        }
        return null;
    }

    private static AttachmentLocator attachmentLocator(ItemRecord record) {
        for (Member member : record.members) {
            if (member.row().media() == record.mediaBytes) {
                return new AttachmentLocator(member.sourceFormat(), member.sourceDigest(),
                        member.row().conversationId(), member.row().sourceRecordId());
            }
        }
        return null;
    }

    private static String hex(byte[] bytes) {
        char[] d = "0123456789abcdef".toCharArray();
        char[] o = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int v = bytes[i] & 0xFF;
            o[i * 2] = d[v >>> 4];
            o[i * 2 + 1] = d[v & 0xF];
        }
        return new String(o);
    }

    private static String sha256Hex(byte[] bytes) {
        try {
            return hex(MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static final class Context {
        final Source source;
        boolean isLegacy;
        boolean isModern;
        String selfAci;
        String accountKey;
        Context(Source source) { this.source = source; }
    }

    private static final class Candidate {
        Context context;
        VaultSourcePublisher.Row row;
        String selfAci;
        String peerAci;
        boolean outgoing;
        boolean ambiguous;
        byte[] canonicalBytes;
        String fallbackId;
    }

    private static final class PeerResult {
        final String peerAci;
        final boolean outgoing;
        PeerResult(String peerAci, boolean outgoing) {
            this.peerAci = peerAci;
            this.outgoing = outgoing;
        }
    }

    private static final class ModernEvidence {
        final String aci;
        final boolean isSelf;
        ModernEvidence(String aci, boolean isSelf) { this.aci = aci; this.isSelf = isSelf; }
    }

    private record Member(VaultSourcePublisher.Row row, String sourceBinding, String sourceDigest,
                          String accountKey, String selfAci, String peerAci, boolean outgoing,
                          boolean legacy, boolean modern, boolean ambiguous,
                          String canonicalHex, long receivedMillis, String sourceFormat) {
        Member {
            Objects.requireNonNull(row, "row");
            Objects.requireNonNull(sourceDigest, "sourceDigest");
            Objects.requireNonNull(sourceFormat, "sourceFormat");
        }
    }

    private record GroupedRecords(String id, String title, List<ItemRecord> records) {
        GroupedRecords {
            Objects.requireNonNull(id, "id");
            Objects.requireNonNull(title, "title");
            records = Objects.requireNonNull(records, "records");
        }
    }

    private static final class ItemRecord {
        final String id;
        final String body;
        final long timestamp;
        final String sender;
        final String peerAci;
        final String accountKey;
        final int sourceCount;
        final int mediaBytes;
        final String sourceDigest;
        final String chatId;
        final boolean merged;
        final List<Member> members;
        ItemRecord(String id, String body, long timestamp, String sender, String peerAci,
                   String accountKey, int sourceCount, int mediaBytes, String sourceDigest,
                   String chatId, boolean merged, List<Member> members) {
            this.id = id;
            this.body = body;
            this.timestamp = timestamp;
            this.sender = sender;
            this.peerAci = peerAci;
            this.accountKey = accountKey;
            this.sourceCount = sourceCount;
            this.mediaBytes = mediaBytes;
            this.sourceDigest = sourceDigest;
            this.chatId = chatId;
            this.merged = merged;
            if (members == null) throw new IllegalArgumentException("members");
            List<Member> copy = new ArrayList<>(members);
            for (Member member : copy) Objects.requireNonNull(member, "members element");
            this.members = Collections.unmodifiableList(copy);
        }
    }
}
