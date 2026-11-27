package com.signalarchiver.publish;

import java.util.Objects;

/** Result returned only after the completed tree has been re-read and verified. */
public record TreePublishResult(String documentId, int fileCount, long byteCount) {

    public TreePublishResult {
        Objects.requireNonNull(documentId, "documentId");
        if (documentId.isEmpty()) {
            throw new IllegalArgumentException("documentId");
        }
        if (fileCount < 0) {
            throw new IllegalArgumentException("fileCount");
        }
        if (byteCount < 0) {
            throw new IllegalArgumentException("byteCount");
        }
    }
}
