package org.signalarchiver.backup;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.TreeSet;
import java.util.regex.Pattern;

/** Writes the stock snapshot's length-delimited FilesFrame stream. */
public final class LocalArchiveFiles {
    private static final Pattern MEDIA_NAME = Pattern.compile("[0-9a-f]{64}");
    private static final int FRAME_LENGTH = 66;
    private static final int MAX_ITEMS = 20_000;

    private LocalArchiveFiles() {}

    public static byte[] encode(Collection<String> mediaNames) throws IOException {
        if (mediaNames.size() > MAX_ITEMS) throw new IOException("Too many local media entries");
        var sorted = new TreeSet<String>();
        for (String name : mediaNames) {
            if (name == null || !MEDIA_NAME.matcher(name).matches()) {
                throw new IOException("Invalid local media name");
            }
            sorted.add(name);
        }

        var manifest = new ByteArrayOutputStream(sorted.size() * (FRAME_LENGTH + 1));
        for (String name : sorted) {
            manifest.write(FRAME_LENGTH);
            manifest.write(0x0A); // FilesFrame.mediaName, length-delimited field 1
            manifest.write(64);
            byte[] ascii = name.getBytes(StandardCharsets.US_ASCII);
            manifest.write(ascii, 0, ascii.length);
        }
        return manifest.toByteArray();
    }
}
