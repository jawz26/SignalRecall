package org.signalarchiver.viewer;

import android.webkit.MimeTypeMap;
import org.signalarchiver.viewer.store.Vault;

import java.io.IOException;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.Locale;
import java.util.function.BooleanSupplier;

/** Writes one attachment to the file explicitly chosen in the Android picker. */
final class AttachmentFileSave {
    private static final String DEFAULT_MIME = "application/octet-stream";

    private AttachmentFileSave() {}

    static String mime(String value) {
        if (value == null || !value.matches("[a-zA-Z0-9][a-zA-Z0-9!#$&^_.+\\-]*/[a-zA-Z0-9][a-zA-Z0-9!#$&^_.+\\-]*")) {
            return DEFAULT_MIME;
        }
        return value.toLowerCase(Locale.ROOT);
    }

    static String suggestedName(String original, String mime) {
        String name = displayName(original);
        if (name != null) return name;
        String extension = MimeTypeMap.getSingleton().getExtensionFromMimeType(mime(mime));
        return "attachment." + (extension == null ? "bin" : extension);
    }

    static String displayName(String original) {
        if (original != null) {
            StringBuilder name = new StringBuilder();
            for (int offset = 0; offset < original.length() && name.length() < 120; ) {
                int value = original.codePointAt(offset);
                offset += Character.charCount(value);
                if (Character.isISOControl(value) || Character.getType(value) == Character.FORMAT) continue;
                name.appendCodePoint("/\\:*?\"<>|".indexOf(value) >= 0 ? '_' : value);
            }
            String cleaned = name.toString().trim();
            if (!cleaned.isEmpty() && !cleaned.equals(".") && !cleaned.equals("..") && !opaqueName(cleaned)) {
                return cleaned;
            }
        }
        return null;
    }

    private static boolean opaqueName(String value) {
        int extension = value.lastIndexOf('.');
        String stem = extension > 0 ? value.substring(0, extension) : value;
        return stem.matches("(?i)(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}|[0-9a-f]{128})")
                || stem.matches("[A-Za-z0-9+_-]{43}=?");
    }

    static void write(Vault.Attachment attachment, OutputStream out, BooleanSupplier cancelled) throws IOException {
        if (attachment.size < 0 || (attachment.bytes == null && attachment.stream == null)) {
            throw new IOException("Attachment unavailable");
        }
        if (attachment.bytes != null && attachment.bytes.length != attachment.size) {
            throw new IOException("Attachment size mismatch");
        }
        byte[] buffer = new byte[64 * 1024];
        try {
            for (long position = 0; position < attachment.size; ) {
                check(cancelled);
                int count = (int) Math.min(buffer.length, attachment.size - position);
                int read;
                if (attachment.stream != null) {
                    read = attachment.stream.readAt(position, buffer, 0, count);
                } else if (attachment.bytes != null) {
                    System.arraycopy(attachment.bytes, (int) position, buffer, 0, count);
                    read = count;
                } else {
                    throw new IOException("Attachment unavailable");
                }
                if (read <= 0 || read > count) throw new IOException("Attachment ended early");
                check(cancelled);
                out.write(buffer, 0, read);
                position += read;
            }
            check(cancelled);
        } finally {
            Arrays.fill(buffer, (byte) 0);
        }
    }

    private static void check(BooleanSupplier cancelled) throws IOException {
        if (cancelled.getAsBoolean()) throw new IOException("Save cancelled");
    }
}
