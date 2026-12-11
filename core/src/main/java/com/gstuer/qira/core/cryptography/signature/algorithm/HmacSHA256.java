package com.gstuer.qira.core.cryptography.signature.algorithm;

import com.gstuer.qira.core.cryptography.EncodedKey;
import com.gstuer.qira.core.cryptography.signature.Authenticator;
import com.gstuer.qira.core.cryptography.signature.DigitalSignature;
import com.gstuer.qira.core.cryptography.signature.Verifier;

import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.Serial;
import java.security.InvalidKeyException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;

public class HmacSHA256 extends Authenticator<SecretKey, SecretKey> {
    public static final String ALGORITHM_IDENTIFIER = "HmacSHA256";
    @Serial
    private static final long serialVersionUID = -4185231154547377403L;

    @Override
    public void initializeKeyPair() {
        SecureRandom random;
        try {
            random = SecureRandom.getInstanceStrong();
        } catch (NoSuchAlgorithmException exception) {
            // Since the algorithm is static, this exception might only be thrown in case of an incompatible platform
            throw new UnsupportedOperationException(exception);
        }
        byte[] randomBytes = new byte[128];
        random.nextBytes(randomBytes);
        SecretKeySpec keySpec = new SecretKeySpec(randomBytes, this.getAlgorithmIdentifier());
        this.setSigningKey(keySpec);
        this.setVerificationKey(keySpec);
    }

    @Override
    public Verifier<SecretKey> getShareableVerifier() {
        // Create new verifier from authenticator omitting the signing key
        Verifier<SecretKey> verifier = new HmacSHA256();
        verifier.setVerificationKey(this.getVerificationKey());
        return verifier;
    }

    @Override
    public DigitalSignature sign(byte[] data) throws InvalidKeyException {
        Mac hmac;
        try {
            hmac = Mac.getInstance(this.getAlgorithmIdentifier());
        } catch (NoSuchAlgorithmException exception) {
            // Since the algorithm is static, this exception might only be thrown in case of an incompatible platform
            throw new UnsupportedOperationException(exception);
        }
        hmac.init(this.getSigningKey());
        return new DigitalSignature(hmac.doFinal(data), this.getAlgorithmIdentifier());
    }

    @Override
    public void setSigningKey(EncodedKey encodedSigningKey) throws InvalidKeySpecException {
        if (!encodedSigningKey.getAlgorithmIdentifier().equals(this.getAlgorithmIdentifier())) {
            throw new IllegalArgumentException("Incompatible algorithm identifier of encoded key.");
        }
        SecretKeySpec keySpec = new SecretKeySpec(encodedSigningKey.getKey(), this.getAlgorithmIdentifier());
        this.setSigningKey(keySpec);
    }

    @Override
    public boolean verify(byte[] data, DigitalSignature signature) {
        Mac hmac;
        try {
            hmac = Mac.getInstance(this.getAlgorithmIdentifier());
        } catch (NoSuchAlgorithmException exception) {
            // Since the algorithm is static, this exception might only be thrown in case of an incompatible platform
            throw new UnsupportedOperationException(exception);
        }

        try {
            hmac.init(this.getVerificationKey());
        } catch (InvalidKeyException exception) {
            return false;
        }
        // The tags are compared in constant time, so that the time taken does not reveal how many leading bytes of a
        // forged tag are correct
        return this.getAlgorithmIdentifier().equals(signature.getAlgorithmIdentifier())
                && MessageDigest.isEqual(hmac.doFinal(data), signature.getData());
    }

    @Override
    public void setVerificationKey(EncodedKey encodedVerificationKey) {
        if (!encodedVerificationKey.getAlgorithmIdentifier().equals(this.getAlgorithmIdentifier())) {
            throw new IllegalArgumentException("Incompatible algorithm identifier of encoded key.");
        }
        SecretKeySpec keySpec = new SecretKeySpec(encodedVerificationKey.getKey(), this.getAlgorithmIdentifier());
        this.setVerificationKey(keySpec);
    }

    @Override
    public String getAlgorithmIdentifier() {
        return ALGORITHM_IDENTIFIER;
    }
}
