package com.gstuer.qira.core.cryptography.signature.algorithm;

import com.gstuer.qira.core.cryptography.signature.AuthenticatorTest;

public class SLHDSASHA2128sTest extends AuthenticatorTest<SLHDSASHA2128s> {
    @Override
    protected SLHDSASHA2128s constructAuthenticator() {
        return new SLHDSASHA2128s();
    }

    @Override
    protected int getWarmUpIterations() {
        // Signing takes long, see the class documentation of the authenticator
        return 2;
    }
}
