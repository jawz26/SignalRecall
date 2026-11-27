package com.example.signalarchivereader.backup;

import java.io.IOException;
import java.util.Base64;
import java.util.UUID;

/** Reads the fields used by Signal's modern writer from a legacy GroupCallUpdateDetails body. */
record LegacyGroupCallEvidence(UUID starter, Long ended) {
    static LegacyGroupCallEvidence read(String body) throws IOException {
        if (body == null || body.isEmpty()) return new LegacyGroupCallEvidence(null, null);
        try {
            var reader = new ProtoReader(Base64.getDecoder().decode(body));
            String startedCallUuid = null;
            Long ended = null;
            while (reader.hasRemaining()) {
                int tag = reader.nextTag();
                switch (tag) {
                    case 18 -> {
                        if (startedCallUuid != null) throw new BackupException("Duplicate group call starter");
                        startedCallUuid = reader.readString();
                    }
                    case 56 -> {
                        if (ended != null) throw new BackupException("Duplicate group call end");
                        ended = reader.readVarint();
                        if (ended < 0) throw new BackupException("Invalid group call end");
                    }
                    case 10, 24, 34, 40, 48, 64 -> reader.skip(tag & 7);
                    default -> throw new BackupException("Unknown group call details");
                }
            }
            UUID starter = null;
            if (startedCallUuid != null && !startedCallUuid.isEmpty()) {
                starter = UUID.fromString(startedCallUuid);
                if (!starter.toString().equalsIgnoreCase(startedCallUuid)) {
                    throw new BackupException("Invalid group call starter");
                }
            }
            return new LegacyGroupCallEvidence(starter, ended == null || ended == 0 ? null : ended);
        } catch (IllegalArgumentException malformed) {
            throw new BackupException("Invalid group call details");
        }
    }
}