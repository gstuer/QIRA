package com.gstuer.qira.core.cryptography;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.Security;

/**
 * Registers the JCA provider of BouncyCastle, which implements the algorithms that the platform does not provide, e.g.
 * Falcon, SLH-DSA, or AES-CCM. The provider is appended to the providers of the platform, so that it serves only the
 * algorithms the platform lacks.
 */
public final class BouncyCastle {
    private BouncyCastle() {
        throw new AssertionError("No instances of this utility class allowed.");
    }

    /**
     * Registers the provider of BouncyCastle unless a provider of its name is registered already. The provider is
     * constructed only if it is registered, as its construction takes several milliseconds. A class whose algorithms or
     * keys require the provider calls this method in its static initializer, so that the provider is registered before
     * an instance of the class is created, also by deserialization.
     */
    public static synchronized void register() {
        if (Security.getProvider(BouncyCastleProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleProvider());
        }
    }
}
