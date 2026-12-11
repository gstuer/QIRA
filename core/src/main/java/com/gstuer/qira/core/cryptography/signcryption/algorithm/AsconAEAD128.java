package com.gstuer.qira.core.cryptography.signcryption.algorithm;

import com.gstuer.qira.core.cryptography.EncodedKey;
import com.gstuer.qira.core.cryptography.Randomness;
import com.gstuer.qira.core.cryptography.signcryption.Signcrypter;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.Serial;
import java.nio.ByteBuffer;
import java.security.InvalidKeyException;
import java.security.SignatureException;
import java.util.Arrays;

/**
 * Represents a {@link Signcrypter signcrypter} based on Ascon-AEAD128, the authenticated encryption with associated
 * data of NIST SP 800-232 (Ascon-based lightweight cryptography), as implemented by BouncyCastle. Its key, nonce, and
 * tag have 128 bits each. The nonce is drawn at random for every message, as a nonce must not repeat under one key, and
 * it precedes the ciphertext and the tag in an encrypted message.
 */
public class AsconAEAD128 extends Signcrypter<SecretKey, SecretKey> {
    public static final String ALGORITHM_IDENTIFIER = "Ascon-AEAD128";
    public static final int KEY_BYTE = 16;
    public static final int NONCE_BYTE = 16;
    public static final int TAG_LENGTH = 128;
    @Serial
    private static final long serialVersionUID = 6403558192305719867L;

    @Override
    public void initializeKeyPair() {
        byte[] key = new byte[KEY_BYTE];
        Randomness.get().nextBytes(key);
        SecretKeySpec keySpec = new SecretKeySpec(key, ALGORITHM_IDENTIFIER);
        this.setEncryptionKey(keySpec);
        this.setDecryptionKey(keySpec);
    }

    @Override
    public byte[] encrypt(byte[] data) throws InvalidKeyException {
        byte[] nonce = new byte[NONCE_BYTE];
        Randomness.get().nextBytes(nonce);
        org.bouncycastle.crypto.engines.AsconAEAD128 engine = this.initializeEngine(true, this.getEncryptionKey(), nonce);

        byte[] ciphertext = new byte[engine.getOutputSize(data.length)];
        int length = engine.processBytes(data, 0, data.length, ciphertext, 0);
        try {
            length += engine.doFinal(ciphertext, length);
        } catch (InvalidCipherTextException exception) {
            // Only thrown when decrypting, i.e. if the tag of a ciphertext does not match
            throw new IllegalStateException(exception);
        }

        return ByteBuffer.allocate(NONCE_BYTE + length)
                .put(nonce)
                .put(ciphertext, 0, length)
                .array();
    }

    @Override
    public byte[] decrypt(byte[] data) throws InvalidKeyException, SignatureException {
        if (data.length < NONCE_BYTE + TAG_LENGTH / Byte.SIZE) {
            throw new SignatureException("Encrypted message is shorter than its nonce and tag.");
        }
        byte[] nonce = Arrays.copyOfRange(data, 0, NONCE_BYTE);
        org.bouncycastle.crypto.engines.AsconAEAD128 engine = this.initializeEngine(false, this.getDecryptionKey(), nonce);

        byte[] plaintext = new byte[engine.getOutputSize(data.length - NONCE_BYTE)];
        int length = engine.processBytes(data, NONCE_BYTE, data.length - NONCE_BYTE, plaintext, 0);
        try {
            length += engine.doFinal(plaintext, length);
        } catch (InvalidCipherTextException exception) {
            // Thrown if the engine is unable to verify the supplied authentication tag
            throw new SignatureException(exception);
        }
        return length == plaintext.length ? plaintext : Arrays.copyOf(plaintext, length);
    }

    @Override
    public void setEncryptionKey(EncodedKey encodedKey) {
        this.setEncryptionKey(this.decodeKey(encodedKey));
    }

    @Override
    public void setDecryptionKey(EncodedKey encodedKey) {
        this.setDecryptionKey(this.decodeKey(encodedKey));
    }

    @Override
    public String getAlgorithmIdentifier() {
        return ALGORITHM_IDENTIFIER;
    }

    private org.bouncycastle.crypto.engines.AsconAEAD128 initializeEngine(boolean isEncrypting, SecretKey key,
                                                                         byte[] nonce) throws InvalidKeyException {
        org.bouncycastle.crypto.engines.AsconAEAD128 engine = new org.bouncycastle.crypto.engines.AsconAEAD128();
        try {
            engine.init(isEncrypting, new AEADParameters(new KeyParameter(key.getEncoded()), TAG_LENGTH, nonce));
        } catch (IllegalArgumentException exception) {
            // Thrown for a key that is not 128 bits long
            throw new InvalidKeyException(exception);
        }
        return engine;
    }

    private SecretKeySpec decodeKey(EncodedKey encodedKey) {
        if (!encodedKey.getAlgorithmIdentifier().equals(this.getAlgorithmIdentifier())) {
            throw new IllegalArgumentException("Incompatible algorithm identifier of encoded key.");
        }
        return new SecretKeySpec(encodedKey.getKey(), this.getAlgorithmIdentifier());
    }
}
