package com.gstuer.qira.core.cryptography.signcryption.algorithm;

import com.gstuer.qira.core.cryptography.signcryption.SigncrypterTest;
import org.junit.jupiter.api.Test;

import java.security.SignatureException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

public class AsconAEAD128Test extends SigncrypterTest<AsconAEAD128> {
    @Override
    protected AsconAEAD128 constructSigncrypter() {
        return new AsconAEAD128();
    }

    /**
     * An encrypted message consists of the 128-bit nonce, the ciphertext, which is as long as the plaintext, and the
     * 128-bit tag.
     */
    @Test
    public void testEncryptedMessageConsistsOfNonceCiphertextAndTag() throws Exception {
        AsconAEAD128 signcrypter = this.constructSigncrypter();
        signcrypter.initializeKeyPair();

        assertEquals(16 + 100 + 16, signcrypter.encrypt(new byte[100]).length);
    }

    /**
     * A modified encrypted message is rejected, whether its nonce, ciphertext, or tag was modified, and so is one that
     * is shorter than its nonce and tag.
     */
    @Test
    public void testModifiedMessageIsRejected() throws Exception {
        AsconAEAD128 signcrypter = this.constructSigncrypter();
        signcrypter.initializeKeyPair();
        byte[] encrypted = signcrypter.encrypt(new byte[100]);

        for (int position : new int[]{0, 16, encrypted.length - 1}) {
            byte[] modified = encrypted.clone();
            modified[position] ^= 1;
            assertThrows(SignatureException.class, () -> signcrypter.decrypt(modified), "Byte " + position);
        }
        assertThrows(SignatureException.class, () -> signcrypter.decrypt(new byte[31]));
    }
}
