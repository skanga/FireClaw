package com.jproxy.server.mitm;

import java.io.Serial;

public class RootCertificateException extends Exception {
    @Serial
    private static final long serialVersionUID = 1L;
    public RootCertificateException(String message, Throwable t) {
        super(message, t);
    }
}
