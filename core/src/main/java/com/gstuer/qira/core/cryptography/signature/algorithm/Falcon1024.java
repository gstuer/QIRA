package com.gstuer.qira.core.cryptography.signature.algorithm;

import com.gstuer.qira.core.cryptography.signature.JcaSignatureAuthenticator;

import java.io.Serial;

/**
 * Represents a {@link com.gstuer.qira.core.cryptography.signature.Signer signer} and
 * {@link com.gstuer.qira.core.cryptography.signature.Verifier verifier} based on Falcon-1024, the lattice-based
 * signature scheme of NIST security category 5 that FN-DSA (FIPS 206) standardizes. As FIPS 206 is a draft, the scheme
 * is Falcon as implemented by BouncyCastle rather than FN-DSA, and it is named accordingly. A signature has a variable
 * length of about 1270 bytes.
 */
public class Falcon1024 extends JcaSignatureAuthenticator {
    public static final String ALGORITHM_IDENTIFIER = "FALCON-1024";
    @Serial
    private static final long serialVersionUID = 6704031349980177825L;

    @Override
    public String getAlgorithmIdentifier() {
        return ALGORITHM_IDENTIFIER;
    }

    @Override
    protected Falcon1024 createInstance() {
        return new Falcon1024();
    }
}
