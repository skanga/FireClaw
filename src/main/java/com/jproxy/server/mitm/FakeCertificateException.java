package com.jproxy.server.mitm;

import java.io.Serial;

public class FakeCertificateException extends RuntimeException {
    @Serial
    private static final long serialVersionUID = 1L;
    public FakeCertificateException(String message, Throwable cause) {
        super(message, cause);
    }
}
