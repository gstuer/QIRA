package com.gstuer.qira.core.cryptography.signcryption.algorithm;

import com.gstuer.qira.core.cryptography.signcryption.SigncrypterTest;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

public class AES256GCMTest extends SigncrypterTest<AES256GCM> {
    @Override
    protected AES256GCM constructSigncrypter() {
        return new AES256GCM();
    }

    /**
     * An encrypted message consists of the 96-bit initialization vector, the ciphertext, which is as long as the
     * plaintext, and the 128-bit tag.
     */
    @Test
    public void testEncryptedMessageConsistsOfInitializationVectorCiphertextAndTag() throws Exception {
        AES256GCM signcrypter = this.constructSigncrypter();
        signcrypter.initializeKeyPair();

        assertEquals(12 + 100 + 16, signcrypter.encrypt(new byte[100]).length);
    }
}
