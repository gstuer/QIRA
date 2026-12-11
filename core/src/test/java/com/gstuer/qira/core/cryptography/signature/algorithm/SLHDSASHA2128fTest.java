package com.gstuer.qira.core.cryptography.signature.algorithm;

import com.gstuer.qira.core.cryptography.signature.AuthenticatorTest;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class SLHDSASHA2128fTest extends AuthenticatorTest<SLHDSASHA2128f> {
    @Override
    protected SLHDSASHA2128f constructAuthenticator() {
        return new SLHDSASHA2128f();
    }

    @Override
    protected int getWarmUpIterations() {
        // Signing takes long, see the class documentation of the authenticator
        return 5;
    }

    /**
     * SLH-DSA signs in its hedged variant, the default of FIPS 205 (Sec. 9.2): the same content signed twice yields two
     * different signatures, which both verify. The deterministic variant would yield the same signature twice.
     */
    @Test
    public void testSigningIsHedged() throws Exception {
        SLHDSASHA2128f authenticator = this.getAuthenticator();
        byte[] data = new byte[100];

        var first = authenticator.sign(data);
        var second = authenticator.sign(data);

        assertFalse(java.util.Arrays.equals(first.getData(), second.getData()), "Signatures must differ.");
        assertTrue(authenticator.verify(data, first));
        assertTrue(authenticator.verify(data, second));
    }
}
