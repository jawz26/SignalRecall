package com.signalarchiver.publish;

import java.util.Objects;

/**
 * Opaque handle for one document (tree root or an attempt-created subfolder).
 * Carries only the provider document id: no Uri, no user-controlled segment.
 */
public record TreeRef(String documentId) {
    public TreeRef {
        Objects.requireNonNull(documentId, "documentId");
        if (documentId.isEmpty()) {
            throw new IllegalArgumentException("documentId");
        }
    }
}
