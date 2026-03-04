package com.jproxy.server.mitm;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

public final class CaMaterialStore {
    public static final String MIGRATION_MARKER = "jproxy-ca-v2.marker";

    private CaMaterialStore() {
    }

    public static boolean rotateOnFirstRun(Path certDir, String alias) throws IOException {
        Path marker = certDir.resolve(MIGRATION_MARKER);
        if (Files.exists(marker)) {
            return false;
        }

        // Drop legacy CA artifacts once, then persist a marker to keep future runs stable.
        Files.deleteIfExists(certDir.resolve(alias + ".p12"));
        Files.deleteIfExists(certDir.resolve(alias + ".pem"));
        Files.writeString(marker, "1", StandardCharsets.UTF_8);
        return true;
    }
}
