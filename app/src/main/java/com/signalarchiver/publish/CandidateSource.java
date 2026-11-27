package com.signalarchiver.publish;

import java.io.IOException;
import java.io.InputStream;

/**
 * An already-validated, already-encrypted, freshly written export candidate living in private
 * project/Android temp storage.
 *
 * This type deliberately has no key material, no recovery phrase and no ability to expose either.
 * The display name must be a fixed name derived from the candidate itself, never from provider
 * output, user input, clipboard, or a decoded path.
 */
public interface CandidateSource {

    /** Fixed file name. Must be a single plain path segment; validated by the controller. */
    String displayName();

    /** Exact encrypted payload length in bytes. Must be positive. */
    long sizeBytes();

    /** Fresh stream over the whole payload. Caller closes it. */
    InputStream openStream() throws IOException;
}
