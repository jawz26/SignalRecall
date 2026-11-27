package com.signalarchiver.publish;

import java.io.IOException;
import java.util.Objects;

/** Typed failure with explicit cleanup status. */
public final class TreePublishException extends IOException {

    public enum Failure {
        CONSENT_DENIED,
        CANCELLED,
        INVALID_CANDIDATE,
        DESTINATION_HAS_SIGNAL_BACKUPS,
        NO_PERMISSION,
        PROVIDER_FAILURE,
        SOURCE_MISMATCH,
        SHORT_WRITE,
        HASH_MISMATCH,
        NAME_CHANGED,
        VERIFICATION_FAILED,
        RESIDUAL_UNCERTAIN
    }

    public enum Cleanup {
        NOT_STARTED,
        CLEAN,
        RESIDUAL,
        UNCERTAIN
    }

    private final Failure failure;
    private final Cleanup cleanup;
    private final String residualDocumentId;

    public TreePublishException(
            Failure failure,
            Cleanup cleanup,
            String residualDocumentId,
            Throwable cause) {
        super(
                Objects.requireNonNull(failure, "failure").name()
                        + " cleanup="
                        + Objects.requireNonNull(cleanup, "cleanup").name(),
                cause);
        this.failure = failure;
        this.cleanup = cleanup;
        this.residualDocumentId = residualDocumentId;
    }

    public Failure failure() {
        return failure;
    }

    public Cleanup cleanup() {
        return cleanup;
    }

    public String residualDocumentId() {
        return residualDocumentId;
    }

    public boolean hasUncertainResidual() {
        return cleanup == Cleanup.UNCERTAIN;
    }
}
