package com.example.signalarchivereader.backup;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Minimal, bounds-checked protobuf reader for Signal's legacy Backups.proto. */
final class ProtoReader {
    private final byte[] data;
    private int position;
    private final int limit;

    ProtoReader(byte[] data) {
        this(data, 0, data.length);
    }

    private ProtoReader(byte[] data, int offset, int length) {
        this.data = data;
        this.position = offset;
        this.limit = offset + length;
    }

    boolean hasRemaining() {
        return position < limit;
    }

    int nextTag() throws BackupException {
        long tag = readVarint();
        if (tag < 8 || tag > Integer.MAX_VALUE) {
            throw new BackupException("Invalid protobuf tag");
        }
        return (int) tag;
    }

    long readVarint() throws BackupException {
        long result = 0;
        for (int shift = 0; shift < 64; shift += 7) {
            require(1);
            int value = data[position++] & 0xff;
            if (shift == 63 && (value & 0xfe) != 0) throw new BackupException("Overflow in protobuf varint");
            result |= (long) (value & 0x7f) << shift;
            if ((value & 0x80) == 0) {
                return result;
            }
        }
        throw new BackupException("Malformed protobuf varint");
    }

    double readDouble() throws BackupException {
        return Double.longBitsToDouble(readFixed64());
    }

    float readFloat() throws BackupException {
        return Float.intBitsToFloat(readFixed32());
    }

    byte[] readBytes() throws BackupException {
        long rawLength = readVarint();
        if (rawLength < 0 || rawLength > Integer.MAX_VALUE) {
            throw new BackupException("Invalid protobuf field length");
        }
        int length = (int) rawLength;
        require(length);
        byte[] value = Arrays.copyOfRange(data, position, position + length);
        position += length;
        return value;
    }

    String readString() throws BackupException {
        return new String(readBytes(), StandardCharsets.UTF_8);
    }

    ProtoReader readMessage() throws BackupException {
        long rawLength = readVarint();
        if (rawLength < 0 || rawLength > Integer.MAX_VALUE) {
            throw new BackupException("Invalid protobuf message length");
        }
        int length = (int) rawLength;
        require(length);
        ProtoReader nested = new ProtoReader(data, position, length);
        position += length;
        return nested;
    }

    void skip(int wireType) throws BackupException {
        switch (wireType) {
            case 0:
                readVarint();
                break;
            case 1:
                require(8);
                position += 8;
                break;
            case 2:
                long rawLength = readVarint();
                if (rawLength < 0 || rawLength > Integer.MAX_VALUE) {
                    throw new BackupException("Invalid protobuf field length");
                }
                require((int) rawLength);
                position += (int) rawLength;
                break;
            case 5:
                require(4);
                position += 4;
                break;
            default:
                throw new BackupException("Unsupported protobuf wire type: " + wireType);
        }
    }

    private long readFixed64() throws BackupException {
        require(8);
        long result = 0;
        for (int i = 0; i < 8; i++) {
            result |= (long) (data[position++] & 0xff) << (8 * i);
        }
        return result;
    }

    private int readFixed32() throws BackupException {
        require(4);
        int result = 0;
        for (int i = 0; i < 4; i++) {
            result |= (data[position++] & 0xff) << (8 * i);
        }
        return result;
    }

    private void require(int count) throws BackupException {
        if (count < 0 || position > limit - count) {
            throw new BackupException("Truncated protobuf message");
        }
    }
}
