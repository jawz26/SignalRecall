package com.example.signalarchivereader.backup;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.UUID;
import java.nio.ByteBuffer;
import okio.ByteString;

/** Source fields used by Signal's DecryptedGroup to archive snapshot conversion. */
public record LegacyGroupEvidence(String title, String avatar, int revision, int timer,
                                  List<Integer> access, List<Member> members,
                                  String description, boolean announcements, boolean terminated,
                                  List<PendingMember> pending, List<TimedMember> requesting,
                                  ByteString invitePassword, List<TimedMember> banned) {
    private static final int MAX_MEMBERS = 1000;

    public record PendingMember(ByteString id, int role, ByteString addedBy, long timestamp) {}
    public record TimedMember(ByteString id, long timestamp) {}
    public record Member(UUID aci, int role, int joinedAt, String label, String emoji) {}

    static LegacyGroupEvidence read(byte[] bytes) throws IOException {
        if (bytes.length > 128 * 1024) throw new BackupException("Group snapshot exceeds export limits");
        var reader = new ProtoReader(bytes);
        var members = new ArrayList<Member>();
        var ids = new HashSet<UUID>();
        var pending = new ArrayList<PendingMember>();
        var requesting = new ArrayList<TimedMember>();
        var banned = new ArrayList<TimedMember>();
        var pendingIds = new HashSet<ByteString>();
        var requestingIds = new HashSet<ByteString>();
        var bannedIds = new HashSet<ByteString>();
        var invitePassword = ByteString.EMPTY;
        String title = "", avatar = "", description = "";
        int revision = 0, timer = 0;
        boolean announcements = false, terminated = false;
        List<Integer> access = List.of();
        while (reader.hasRemaining()) {
            switch (reader.nextTag()) {
                case 18 -> title = reader.readString();
                case 26 -> avatar = reader.readString();
                case 34 -> {
                    var field = reader.readMessage();
                    if (field.hasRemaining()) {
                        if (field.nextTag() != 8) throw unsupported();
                        timer = number(field);
                    }
                    if (field.hasRemaining()) throw unsupported();
                }
                case 42 -> access = access(reader.readMessage());
                case 48 -> revision = number(reader);
                case 58 -> {
                    Member member = member(reader.readMessage());
                    if (!ids.add(member.aci()) || members.size() >= MAX_MEMBERS) throw unsupported();
                    members.add(member);
                }
                case 66 -> {
                    var value = pending(reader.readMessage());
                    add(pending, pendingIds, value.id(), value);
                }
                case 74 -> {
                    var value = timed(reader.readMessage(), true);
                    add(requesting, requestingIds, value.id(), value);
                }
                case 82 -> invitePassword = ByteString.of(reader.readBytes());
                case 90 -> description = reader.readString();
                case 96 -> {
                    int state = number(reader);
                    if (state > 2) throw unsupported();
                    announcements = state == 1;
                }
                case 106 -> {
                    var value = timed(reader.readMessage(), false);
                    add(banned, bannedIds, value.id(), value);
                }
                case 112 -> terminated = flag(reader);
                case 512, 520 -> {
                    if (flag(reader)) throw unsupported();
                }
                default -> throw unsupported();
            }
        }
        return new LegacyGroupEvidence(title, avatar, revision, timer, access, List.copyOf(members),
                description, announcements, terminated, List.copyOf(pending), List.copyOf(requesting),
                invitePassword, List.copyOf(banned));
    }

    private static <T> void add(List<T> members, HashSet<ByteString> ids, ByteString id, T member)
            throws BackupException {
        if (members.size() >= MAX_MEMBERS || !ids.add(id)) throw unsupported();
        members.add(member);
    }

    private static PendingMember pending(ProtoReader reader) throws IOException {
        ByteString id = null, addedBy = null;
        int role = 0;
        long timestamp = 0;
        while (reader.hasRemaining()) {
            switch (reader.nextTag()) {
                case 10 -> id = readId(reader, id, true);
                case 16 -> role = number(reader);
                case 26 -> addedBy = readId(reader, addedBy, false);
                case 32 -> timestamp = timestamp(reader);
                case 42 -> reader.skip(2); // The archive stores the service ID, without ciphertext.
                default -> throw unsupported();
            }
        }
        if (id == null || addedBy == null || role > 2) throw unsupported();
        return new PendingMember(id, role, addedBy, timestamp);
    }

    private static TimedMember timed(ProtoReader reader, boolean requesting) throws IOException {
        ByteString id = null;
        long time = 0;
        while (reader.hasRemaining()) {
            int tag = reader.nextTag();
            if (tag == 10) id = readId(reader, id, !requesting);
            else if (tag == (requesting ? 32 : 16)) time = timestamp(reader);
            else if (requesting && tag == 18) reader.skip(2); // Profile keys belong to contacts.
            else throw unsupported();
        }
        if (id == null) throw unsupported();
        return new TimedMember(id, time);
    }

    private static ByteString readId(ProtoReader reader, ByteString previous, boolean allowPni)
            throws IOException {
        byte[] bytes = reader.readBytes();
        boolean aci = bytes.length == 16;
        boolean pni = allowPni && bytes.length == 17 && bytes[0] == 1;
        if (previous != null || !(aci || pni)) throw unsupported();
        return ByteString.of(bytes);
    }

    private static long timestamp(ProtoReader reader) throws IOException {
        long value = reader.readVarint();
        if (value < 0) throw unsupported();
        return value;
    }

    private static Member member(ProtoReader reader) throws IOException {
        UUID aci = null;
        int role = 0, version = 0;
        String label = "", emoji = "";
        while (reader.hasRemaining()) {
            switch (reader.nextTag()) {
                case 10 -> {
                    byte[] bytes = reader.readBytes();
                    if (bytes.length != 16 || aci != null) throw unsupported();
                    var buffer = ByteBuffer.wrap(bytes);
                    aci = new UUID(buffer.getLong(), buffer.getLong());
                }
                case 16 -> role = number(reader);
                case 26, 50 -> reader.skip(2); // Contact metadata, not part of the backup group member.
                case 40 -> version = number(reader);
                case 58 -> emoji = reader.readString();
                case 66 -> label = reader.readString();
                default -> throw unsupported();
            }
        }
        // Signal's archive exporter only emits the emoji alongside a text label.
        // Refuse an emoji-only source field instead of dropping it silently.
        if (aci == null || role > 2 || (!emoji.isEmpty() && label.isBlank())) throw unsupported();
        return new Member(aci, role, version, label, emoji);
    }

    private static List<Integer> access(ProtoReader reader) throws IOException {
        int attributes = 0, members = 0, invite = 0, labels = 0;
        while (reader.hasRemaining()) {
            int tag = reader.nextTag();
            int value = number(reader);
            if (value > 4) throw unsupported();
            switch (tag) {
                case 8 -> attributes = value;
                case 16 -> members = value;
                case 24 -> invite = value;
                case 32 -> labels = value;
                default -> throw unsupported();
            }
        }
        return List.of(attributes, members, invite, labels);
    }

    private static int number(ProtoReader reader) throws IOException {
        long value = reader.readVarint();
        if (value < 0 || value > Integer.MAX_VALUE) throw unsupported();
        return (int) value;
    }

    private static boolean flag(ProtoReader reader) throws IOException {
        int value = number(reader);
        if (value > 1) throw unsupported();
        return value == 1;
    }

    private static BackupException unsupported() {
        return new BackupException("Unsupported v298 group snapshot");
    }
}
