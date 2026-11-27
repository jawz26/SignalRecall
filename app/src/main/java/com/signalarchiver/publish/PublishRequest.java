package com.signalarchiver.publish;

import java.io.IOException;
import java.util.Objects;

/**
 * Inputs for exactly one publication attempt.
 *
 * {@code factory} is invoked only after every hard gate passes, so a denied consent, a missing
 * destination, an invalid candidate or a cancelled attempt performs zero provider calls.
 */
public record PublishRequest(
        PublishConsent consent,
        ProviderFactory factory,
        CandidateSource candidate,
        AttemptGate gate) {

    public PublishRequest {
        Objects.requireNonNull(consent, "consent");
        Objects.requireNonNull(gate, "gate");
    }

    /** Opens the provider bound to the SAF ACTION_OPEN_DOCUMENT_TREE result. */
    @FunctionalInterface
    public interface ProviderFactory {
        TreeProvider open() throws IOException;
    }

    /** Mirrors the activity generation token: false means the attempt is no longer wanted. */
    @FunctionalInterface
    public interface AttemptGate {
        boolean isActive();
    }

    /**
     * Consent and picker evidence for this attempt. Never key material.
     * {@code attemptId} is an opaque random token, not derived from any key.
     */
    public record PublishConsent(boolean granted, String attemptId) {
        public PublishConsent {
            Objects.requireNonNull(attemptId, "attemptId");
            if (attemptId.isEmpty()) {
                throw new IllegalArgumentException("attemptId");
            }
        }

        static PublishConsent deniedForTest() {
            return denied("test-denied");
        }

        static PublishConsent grantedForTest(String attemptId) {
            return new PublishConsent(true, attemptId);
        }

        public static PublishConsent denied(String attemptId) {
            return new PublishConsent(false, attemptId);
        }
    }
}
