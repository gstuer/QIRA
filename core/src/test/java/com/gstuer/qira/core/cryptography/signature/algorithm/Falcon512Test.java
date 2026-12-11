package com.gstuer.qira.core.cryptography.signature.algorithm;

import com.gstuer.qira.core.cryptography.signature.AuthenticatorTest;

public class Falcon512Test extends AuthenticatorTest<Falcon512> {
    @Override
    protected Falcon512 constructAuthenticator() {
        return new Falcon512();
    }
}
