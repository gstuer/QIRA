package com.gstuer.qira.core.cryptography.signature.algorithm;

import com.gstuer.qira.core.cryptography.signature.JcaSignatureAuthenticator;

import java.io.Serial;

/**
 * Represents a {@link com.gstuer.qira.core.cryptography.signature.Signer signer} and
 * {@link com.gstuer.qira.core.cryptography.signature.Verifier verifier} based on SLH-DSA (FIPS 205) with the parameter
 * set SLH-DSA-SHA2-128f, i.e. the stateless hash-based signature scheme with SHA-2 at NIST security category 1 in its
 * variant for fast signing, whose signatures are large (17088 bytes).
 */
public class SLHDSASHA2128f extends JcaSignatureAuthenticator {
    public static final String ALGORITHM_IDENTIFIER = "SLH-DSA-SHA2-128F";
    @Serial
    private static final long serialVersionUID = -3980386561960042355L;

    @Override
    public String getAlgorithmIdentifier() {
        return ALGORITHM_IDENTIFIER;
    }

    @Override
    protected SLHDSASHA2128f createInstance() {
        return new SLHDSASHA2128f();
    }
}
