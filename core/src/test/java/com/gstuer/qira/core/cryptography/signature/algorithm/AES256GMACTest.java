package com.gstuer.qira.core.cryptography.signature.algorithm;

import com.gstuer.qira.core.cryptography.signature.AuthenticatorTest;
import com.gstuer.qira.core.cryptography.signature.DigitalSignature;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class AES256GMACTest extends AuthenticatorTest<AES256GMAC> {
    @Override
    protected AES256GMAC constructAuthenticator() {
        return new AES256GMAC();
    }

    /**
     * A signature consists of the initialization vector and the 128-bit tag, i.e. 16 bytes rather than 128.
     */
    @Test
    public void testSignatureConsistsOfInitializationVectorAndTag() {
        DigitalSignature signature = this.getAuthenticator().sign(this.data());

        assertEquals(AES256GMAC.INITIALIZATION_VECTOR_BYTE + 16, signature.getData().length);
    }

    /**
     * A signature with appended bytes is rejected, so that a signature has a single valid encoding.
     */
    @Test
    public void testSignatureWithAppendedBytesIsRejected() {
        byte[] data = this.data();
        DigitalSignature signature = this.getAuthenticator().sign(data);
        byte[] extended = Arrays.copyOf(signature.getData(), signature.getData().length + 1);

        assertTrue(this.getAuthenticator().verify(data, signature));
        assertFalse(this.getAuthenticator().verify(data,
                new DigitalSignature(extended, signature.getAlgorithmIdentifier())));
    }

    private byte[] data() {
        byte[] data = new byte[1500];
        new Random(1).nextBytes(data);
        return data;
    }
}
