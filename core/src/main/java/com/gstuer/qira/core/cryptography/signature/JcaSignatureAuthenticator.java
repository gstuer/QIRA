package com.gstuer.qira.core.cryptography.signature;

import com.gstuer.qira.core.cryptography.EncodedKey;
import com.gstuer.qira.core.cryptography.Randomness;

import java.io.Serial;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

/**
 * Represents a {@link Signer signer} and {@link Verifier verifier} of a digital signature scheme of the Java
 * Cryptography Architecture (JCA), e.g. ML-DSA, which the platform provides, or Falcon and SLH-DSA, which the provider
 * of BouncyCastle provides (see {@link Authenticator}). The keys of a scheme are decoded by its key factory.
 * <p>
 * A subclass names the scheme and its parameter set by the JCA algorithm identifier only, e.g. {@code FALCON-512}.
 */
public abstract class JcaSignatureAuthenticator extends Authenticator<PrivateKey, PublicKey> {
    @Serial
    private static final long serialVersionUID = 2918843364317406771L;

    @Override
    public DigitalSignature sign(byte[] data) throws InvalidKeyException, SignatureException {
        Signature signer = this.getSignatureInstance();
        // With a source of randomness, SLH-DSA signs in its hedged variant, which FIPS 205 (Sec. 9.2) makes the default
        // and recommends where side channels are a concern. Without one, BouncyCastle signs deterministically, i.e. the
        // same content twice yields the same signature, which FIPS 205 leaves to platforms without a random generator.
        signer.initSign(this.getSigningKey(), Randomness.get());
        signer.update(data);
        return new DigitalSignature(signer.sign(), this.getAlgorithmIdentifier());
    }

    @Override
    public boolean verify(byte[] data, DigitalSignature signature) {
        Signature verifier = this.getSignatureInstance();
        try {
            verifier.initVerify(this.getVerificationKey());
            verifier.update(data);
            return verifier.verify(signature.getData());
        } catch (InvalidKeyException | SignatureException exception) {
            return false;
        }
    }

    @Override
    public void setSigningKey(EncodedKey encodedSigningKey) throws InvalidKeySpecException {
        PrivateKey privateKey = this.getKeyFactory().generatePrivate(new PKCS8EncodedKeySpec(encodedSigningKey.getKey()));
        this.setSigningKey(privateKey);
    }

    @Override
    public void setVerificationKey(EncodedKey encodedVerificationKey) throws InvalidKeySpecException {
        PublicKey publicKey = this.getKeyFactory().generatePublic(new X509EncodedKeySpec(encodedVerificationKey.getKey()));
        this.setVerificationKey(publicKey);
    }

    @Override
    public void initializeKeyPair() {
        KeyPairGenerator keyPairGenerator;
        try {
            keyPairGenerator = KeyPairGenerator.getInstance(this.getAlgorithmIdentifier());
        } catch (NoSuchAlgorithmException exception) {
            // Since the algorithm is static, this exception might only be thrown in case of an incompatible platform
            throw new IllegalStateException(exception);
        }
        KeyPair keyPair = keyPairGenerator.generateKeyPair();
        this.setSigningKey(keyPair.getPrivate());
        this.setVerificationKey(keyPair.getPublic());
    }

    @Override
    public Verifier<PublicKey> getShareableVerifier() {
        // Create new verifier from authenticator omitting the signing key
        JcaSignatureAuthenticator verifier = this.createInstance();
        verifier.setVerificationKey(this.getVerificationKey());
        return verifier;
    }

    /**
     * Creates an authenticator of the same scheme and parameter set without keys.
     *
     * @return the new authenticator.
     */
    protected abstract JcaSignatureAuthenticator createInstance();

    private Signature getSignatureInstance() {
        try {
            return Signature.getInstance(this.getAlgorithmIdentifier());
        } catch (NoSuchAlgorithmException exception) {
            // Since the algorithm is static, this exception might only be thrown in case of an incompatible platform
            throw new UnsupportedOperationException(exception);
        }
    }

    private KeyFactory getKeyFactory() {
        try {
            return KeyFactory.getInstance(this.getAlgorithmIdentifier());
        } catch (NoSuchAlgorithmException exception) {
            // Since the algorithm is static, this exception might only be thrown in case of an incompatible platform
            throw new UnsupportedOperationException(exception);
        }
    }
}
