package com.gstuer.qira.core.cryptography.signature.algorithm;

import com.gstuer.qira.core.cryptography.signature.AuthenticatorTest;

public class Falcon1024Test extends AuthenticatorTest<Falcon1024> {
    @Override
    protected Falcon1024 constructAuthenticator() {
        return new Falcon1024();
    }
}
