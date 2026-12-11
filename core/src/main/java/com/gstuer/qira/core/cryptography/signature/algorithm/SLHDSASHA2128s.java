package com.gstuer.qira.core.cryptography.signature.algorithm;

import com.gstuer.qira.core.cryptography.signature.JcaSignatureAuthenticator;

import java.io.Serial;

/**
 * Represents a {@link com.gstuer.qira.core.cryptography.signature.Signer signer} and
 * {@link com.gstuer.qira.core.cryptography.signature.Verifier verifier} based on SLH-DSA (FIPS 205) with the parameter
 * set SLH-DSA-SHA2-128s, i.e. the stateless hash-based signature scheme with SHA-2 at NIST security category 1 in its
 * variant for small signatures (7856 bytes), whose signing is slow.
 */
public class SLHDSASHA2128s extends JcaSignatureAuthenticator {
    public static final String ALGORITHM_IDENTIFIER = "SLH-DSA-SHA2-128S";
    @Serial
    private static final long serialVersionUID = -1163332717551821204L;

    @Override
    public String getAlgorithmIdentifier() {
        return ALGORITHM_IDENTIFIER;
    }

    @Override
    protected SLHDSASHA2128s createInstance() {
        return new SLHDSASHA2128s();
    }
}
