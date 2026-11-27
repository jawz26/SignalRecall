package com.example.signalarchivereader.backup;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

final class BackupFrame {
    enum Kind { HEADER, STATEMENT, PREFERENCE, ATTACHMENT, VERSION, END, AVATAR, STICKER, KEY_VALUE, UNKNOWN }

    static final class Header {
        byte[] iv;
        byte[] salt;
        int version;
    }

    static final class SqlParameter {
        enum Type { STRING, INTEGER, DOUBLE, BLOB, NULL }
        final Type type;
        final Object value;

        SqlParameter(Type type, Object value) {
            this.type = type;
            this.value = value;
        }
    }

    static final class Statement {
        String sql;
        final List<SqlParameter> parameters = new ArrayList<>();
    }

    static final class BinaryRecord {
        long rowId;
        long attachmentId;
        long length;
        String name;
        String recipientId;
    }

    Kind kind = Kind.UNKNOWN;
    Header header;
    Statement statement;
    BinaryRecord binary;
    int databaseVersion;
    boolean accountPoolFrame;
    byte[] accountPool;
    String accountPublicKeyFingerprint;

    static BackupFrame decode(byte[] encoded) throws BackupException {
        return decode(encoded, false);
    }

    static BackupFrame decode(byte[] encoded, boolean capturePool) throws BackupException {
        if (encoded.length == 0) {
            throw new BackupException("Empty backup frame");
        }
        BackupFrame frame = new BackupFrame();
        ProtoReader reader = new ProtoReader(encoded);
        ProtoReader accountData = null;
        while (reader.hasRemaining()) {
            int tag = reader.nextTag();
            int field = tag >>> 3;
            int wire = tag & 7;
            if (field >= 1 && field <= 9 && frame.kind != Kind.UNKNOWN) throw new BackupException("Ambiguous backup frame");
            switch (field) {
                case 1:
                    requireWire(field, wire, 2);
                    frame.kind = Kind.HEADER;
                    frame.header = decodeHeader(reader.readMessage());
                    break;
                case 2:
                    requireWire(field, wire, 2);
                    frame.kind = Kind.STATEMENT;
                    frame.statement = decodeStatement(reader.readMessage());
                    break;
                case 3:
                    requireWire(field, wire, 2);
                    frame.kind = Kind.PREFERENCE;
                    reader.readMessage();
                    break;
                case 4:
                    requireWire(field, wire, 2);
                    frame.kind = Kind.ATTACHMENT;
                    frame.binary = decodeAttachment(reader.readMessage());
                    break;
                case 5:
                    requireWire(field, wire, 2);
                    frame.kind = Kind.VERSION;
                    frame.databaseVersion = decodeVersion(reader.readMessage());
                    break;
                case 6:
                    requireWire(field, wire, 0);
                    if (reader.readVarint() != 0) frame.kind = Kind.END;
                    break;
                case 7:
                    requireWire(field, wire, 2);
                    frame.kind = Kind.AVATAR;
                    frame.binary = decodeAvatar(reader.readMessage());
                    break;
                case 8:
                    requireWire(field, wire, 2);
                    frame.kind = Kind.STICKER;
                    frame.binary = decodeSticker(reader.readMessage());
                    break;
                case 9:
                    requireWire(field, wire, 2);
                    frame.kind = Kind.KEY_VALUE;
                    ProtoReader data = reader.readMessage();
                    if (capturePool) accountData = data;
                    break;
                default:
                    reader.skip(wire);
            }
        }
        if (accountData != null) readAccountData(accountData, frame);
        return frame;
    }

    private static void readAccountData(ProtoReader data, BackupFrame frame) throws BackupException {
        if (!data.hasRemaining() || data.nextTag() != 10) return;
        String key = data.readString();
        if ("account.aci_identity_public_key".equals(key)) {
            if (!data.hasRemaining() || data.nextTag() != 18) return;
            byte[] value = data.readBytes();
            try {
                if (!data.hasRemaining()) frame.accountPublicKeyFingerprint = LegacyPublicOwnerEvidence.fingerprint(value);
            } finally { java.util.Arrays.fill(value, (byte) 0); }
            return;
        }
        if (!"account.account_entropy_pool".equals(key)) return;
        frame.accountPoolFrame = true;
        byte[] value = null;
        try {
            if (!data.hasRemaining() || data.nextTag() != 58) return;
            value = data.readBytes();
            if (value.length != 64 || data.hasRemaining()) return;
            for (byte b : value) {
                if (!(b >= '0' && b <= '9' || b >= 'a' && b <= 'z')) return;
            }
            frame.accountPool = value;
            value = null;
        } finally {
            if (value != null) java.util.Arrays.fill(value, (byte) 0);
        }
    }

    private static Header decodeHeader(ProtoReader reader) throws BackupException {
        Header header = new Header();
        while (reader.hasRemaining()) {
            int tag = reader.nextTag();
            int field = tag >>> 3;
            int wire = tag & 7;
            if (field == 1) {
                requireWire(field, wire, 2);
                header.iv = reader.readBytes();
            } else if (field == 2) {
                requireWire(field, wire, 2);
                header.salt = reader.readBytes();
            } else if (field == 3) {
                requireWire(field, wire, 0);
                long version = reader.readVarint();
                if (version > Integer.MAX_VALUE) throw new BackupException("Invalid backup version");
                header.version = (int) version;
            } else {
                reader.skip(wire);
            }
        }
        return header;
    }

    private static Statement decodeStatement(ProtoReader reader) throws BackupException {
        Statement statement = new Statement();
        while (reader.hasRemaining()) {
            int tag = reader.nextTag();
            int field = tag >>> 3;
            int wire = tag & 7;
            if (field == 1) {
                requireWire(field, wire, 2);
                statement.sql = reader.readString();
            } else if (field == 2) {
                requireWire(field, wire, 2);
                if (statement.parameters.size() >= 512) throw new BackupException("Too many SQL parameters");
                statement.parameters.add(decodeParameter(reader.readMessage()));
            } else {
                reader.skip(wire);
            }
        }
        return statement;
    }

    private static SqlParameter decodeParameter(ProtoReader reader) throws BackupException {
        SqlParameter result = new SqlParameter(SqlParameter.Type.NULL, null);
        while (reader.hasRemaining()) {
            int tag = reader.nextTag();
            int field = tag >>> 3;
            int wire = tag & 7;
            switch (field) {
                case 1:
                    requireWire(field, wire, 2);
                    result = new SqlParameter(SqlParameter.Type.STRING, reader.readString());
                    break;
                case 2:
                    requireWire(field, wire, 0);
                    result = new SqlParameter(SqlParameter.Type.INTEGER, reader.readVarint());
                    break;
                case 3:
                    requireWire(field, wire, 1);
                    result = new SqlParameter(SqlParameter.Type.DOUBLE, reader.readDouble());
                    break;
                case 4:
                    requireWire(field, wire, 2);
                    result = new SqlParameter(SqlParameter.Type.BLOB, reader.readBytes());
                    break;
                case 5:
                    requireWire(field, wire, 0);
                    reader.readVarint();
                    result = new SqlParameter(SqlParameter.Type.NULL, null);
                    break;
                default:
                    reader.skip(wire);
            }
        }
        return result;
    }

    private static BinaryRecord decodeAttachment(ProtoReader reader) throws BackupException {
        BinaryRecord record = new BinaryRecord();
        while (reader.hasRemaining()) {
            int tag = reader.nextTag();
            int field = tag >>> 3;
            int wire = tag & 7;
            if (field == 1) {
                requireWire(field, wire, 0);
                record.rowId = reader.readVarint();
            } else if (field == 2) {
                requireWire(field, wire, 0);
                record.attachmentId = reader.readVarint();
            } else if (field == 3) {
                requireWire(field, wire, 0);
                record.length = reader.readVarint();
            } else {
                reader.skip(wire);
            }
        }
        return record;
    }

    private static BinaryRecord decodeAvatar(ProtoReader reader) throws BackupException {
        BinaryRecord record = new BinaryRecord();
        while (reader.hasRemaining()) {
            int tag = reader.nextTag();
            int field = tag >>> 3;
            int wire = tag & 7;
            if (field == 1) {
                requireWire(field, wire, 2);
                record.name = reader.readString();
            } else if (field == 2) {
                requireWire(field, wire, 0);
                record.length = reader.readVarint();
            } else if (field == 3) {
                requireWire(field, wire, 2);
                record.recipientId = reader.readString();
            } else {
                reader.skip(wire);
            }
        }
        return record;
    }

    private static BinaryRecord decodeSticker(ProtoReader reader) throws BackupException {
        BinaryRecord record = new BinaryRecord();
        while (reader.hasRemaining()) {
            int tag = reader.nextTag();
            int field = tag >>> 3;
            int wire = tag & 7;
            if (field == 1) {
                requireWire(field, wire, 0);
                record.rowId = reader.readVarint();
            } else if (field == 2) {
                requireWire(field, wire, 0);
                record.length = reader.readVarint();
            } else {
                reader.skip(wire);
            }
        }
        return record;
    }

    private static int decodeVersion(ProtoReader reader) throws BackupException {
        int version = 0;
        while (reader.hasRemaining()) {
            int tag = reader.nextTag();
            int field = tag >>> 3;
            int wire = tag & 7;
            if (field == 1) {
                requireWire(field, wire, 0);
                long value = reader.readVarint();
                if (value > Integer.MAX_VALUE) throw new BackupException("Invalid database version");
                version = (int) value;
            } else {
                reader.skip(wire);
            }
        }
        return version;
    }

    private static void requireWire(int field, int actual, int expected) throws BackupException {
        if (actual != expected) {
            throw new BackupException("Invalid protobuf wire type for field " + field);
        }
    }

    List<SqlParameter> parameters() {
        return statement == null ? Collections.emptyList() : statement.parameters;
    }
}
