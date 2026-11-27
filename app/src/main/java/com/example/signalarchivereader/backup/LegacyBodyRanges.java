package com.example.signalarchivereader.backup;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import com.example.signalarchivereader.backup.LegacyLayoutReader.ExportTextRange;
import com.example.signalarchivereader.backup.LegacyLayoutReader.ExportTextStyle;

/** Reads the Android database BodyRangeList fields with verified modern equivalents. */
final class LegacyBodyRanges {
    private static final int MAX_ENCODED_BYTES = 64 * 1024;
    static final int MAX_RANGES = 512;
    private static final ExportTextStyle[] STYLES = ExportTextStyle.values();

    private LegacyBodyRanges() {}

    static List<ExportTextRange> read(byte[] value, String body) throws IOException {
        if (body == null || value.length > MAX_ENCODED_BYTES) throw new BackupException("Invalid message ranges");
        var list = new ProtoReader(value);
        var result = new ArrayList<ExportTextRange>();
        while (list.hasRemaining()) {
            if (list.nextTag() != 10 || result.size() >= MAX_RANGES) throw new BackupException("Unsupported message ranges");
            result.add(range(list.readMessage(), body));
        }
        return List.copyOf(result);
    }

    private static ExportTextRange range(ProtoReader range, String body) throws IOException {
        long start = 0, length = 0;
        String mentionUuid = null;
        Long wireStyle = null;
        while (range.hasRemaining()) {
            switch (range.nextTag()) {
                case 8 -> start = range.readVarint();
                case 16 -> length = range.readVarint();
                case 26 -> {
                    mentionUuid = range.readString();
                    wireStyle = null;
                }
                case 32 -> {
                    wireStyle = range.readVarint();
                    mentionUuid = null;
                }
                case 42, 50 -> {
                    // URL and button values have no destination. A later retained value can replace either one.
                    range.skip(2);
                    wireStyle = null;
                    mentionUuid = null;
                }
                default -> throw new BackupException("Unknown message range field");
            }
        }

        UUID mention = null;
        ExportTextStyle style = null;
        if (mentionUuid != null) {
            try { mention = UUID.fromString(mentionUuid); }
            catch (IllegalArgumentException malformed) { throw new BackupException("Invalid range mention"); }
            if (!mention.toString().equalsIgnoreCase(mentionUuid)) throw new BackupException("Invalid range mention");
        } else if (wireStyle != null && wireStyle >= 0 && wireStyle < STYLES.length) {
            style = STYLES[wireStyle.intValue()];
        }
        if (start < 0 || start > Integer.MAX_VALUE || length <= 0 || length > Integer.MAX_VALUE) {
            throw new BackupException("Invalid message range bounds");
        }
        var result = new ExportTextRange((int) start, (int) length, style, mention);
        if (!result.fits(body)) throw new BackupException("Unsupported message range");
        return result;
    }

    static boolean validSpan(String body, int start, int length) {
        return body != null && start >= 0 && start < body.length() && length > 0 && length <= body.length() - start
                && !boundaryInsidePair(body, start) && !boundaryInsidePair(body, start + length);
    }
    private static boolean boundaryInsidePair(String body, int offset) {
        return offset > 0 && offset < body.length()
                && Character.isHighSurrogate(body.charAt(offset - 1)) && Character.isLowSurrogate(body.charAt(offset));
    }
}