package com.signalarchiver.publish;

import java.util.Objects;

/** One observed child of a document tree, exactly as the provider reported it. */
public record ChildEntry(String documentId, String displayName, String mimeType) {
    public ChildEntry {
        Objects.requireNonNull(documentId, "documentId");
        Objects.requireNonNull(displayName, "displayName");
        mimeType = Objects.requireNonNull(mimeType, "mimeType");
        if (documentId.isEmpty() || displayName.isEmpty()) {
            throw new IllegalArgumentException("empty id or display name");
        }
    }
}
