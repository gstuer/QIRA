package com.gstuer.qira.core.cryptography.signature.algorithm;

import com.gstuer.qira.core.cryptography.signature.JcaSignatureAuthenticator;
import com.gstuer.qira.core.cryptography.signature.Signer;
import com.gstuer.qira.core.cryptography.signature.Verifier;

import java.io.Serial;

/**
 * Represents a {@link Signer signer} and {@link Verifier verifier} based on the MLDSA44 signature scheme.
 * <p>
 * In order to initialize the object for later verification and signing, use the following approach:
 * <pre>{@code
 * MLDSA44 signer = new MLDSA44();
 * KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance(signer.getAlgorithmIdentifier());
 * KeyPair keyPair = keyPairGenerator.generateKeyPair();
 * signer.setSigningKey(keyPair.getPrivate());
 * signer.setVerificationKey(keyPair.getPublic());
 * }</pre>
 * <p>
 * To sign and verify byte-based data use:
 * <pre>{@code
 * DigitalSignature signature = signer.sign(packet.getRawData());
 * boolean verified = signer.verify(packet.getRawData(), signature);
 * }</pre>
 * <p>
 * To use an externally created public key for verification, encode the key at the signer and decode it at the verifier:
 * <pre>{@code
 * // At the signer
 * byte[] encodedPublicKey = keyPair.getPublic().getEncoded();
 *
 * // At the verifier
 * MLDSA44 verifier = new MLDSA44();
 * KeyFactory keyFactory = KeyFactory.getInstance(verifier.getAlgorithmIdentifier());
 * PublicKey publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(encodedPublicKey));
 * verifier.setVerificationKey(publicKey);
 * }</pre>
 */
public class MLDSA44 extends JcaSignatureAuthenticator {
    public static final String ALGORITHM_IDENTIFIER = "ML-DSA-44";
    @Serial
    private static final long serialVersionUID = -1907703936797829099L;

    @Override
    public String getAlgorithmIdentifier() {
        return ALGORITHM_IDENTIFIER;
    }

    @Override
    protected MLDSA44 createInstance() {
        return new MLDSA44();
    }
}
