package com.gstuer.qira.core.cryptography;

import java.security.SecureRandom;

/**
 * The source of the random numbers of the authenticators and signcrypters, i.e. of their keys and initialization
 * vectors. All of them share one instance of the default {@link SecureRandom}, which is NativePRNG on Linux and safe
 * for use by concurrent threads. {@link SecureRandom#getInstanceStrong()} is not used: on Linux, it returns
 * NativePRNGBlocking, which reads from the blocking /dev/random, and creating an instance per message adds to the time
 * of every signature and encryption.
 */
public final class Randomness {
    private static final SecureRandom SOURCE = new SecureRandom();

    private Randomness() {
        throw new AssertionError("No instances of this utility class allowed.");
    }

    /**
     * Gets the shared source of random numbers.
     *
     * @return the source, which is safe for use by concurrent threads.
     */
    public static SecureRandom get() {
        return SOURCE;
    }
}
