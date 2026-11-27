package com.signalarchiver.publish;

import java.io.IOException;
import java.util.Objects;

/**
 * Inputs for exactly one tree publication attempt.
 *
 * <p>The destination is explicit and required. There is no default location.
 */
public record TreePublishRequest(
        PublishRequest.PublishConsent consent,
        ProviderFactory factory,
        TreeRef destination,
        TreeCandidate candidate,
        PublishRequest.AttemptGate gate) {

    public TreePublishRequest {
        Objects.requireNonNull(consent, "consent");
        Objects.requireNonNull(factory, "factory");
        Objects.requireNonNull(destination, "destination");
        Objects.requireNonNull(candidate, "candidate");
        Objects.requireNonNull(gate, "gate");
    }

    @FunctionalInterface
    public interface ProviderFactory {
        TreePublishProvider open() throws IOException;
    }
}
