package com.jproxy.server.mitm;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CaMaterialStoreTest {
    @TempDir
    Path tempDir;

    @Test
    void rotatesLegacyCaMaterialWhenMarkerIsMissing() throws Exception {
        Path p12 = tempDir.resolve("jproxy-mitm.p12");
        Path pem = tempDir.resolve("jproxy-mitm.pem");
        Files.writeString(p12, "old", StandardCharsets.UTF_8);
        Files.writeString(pem, "old", StandardCharsets.UTF_8);

        boolean rotated = CaMaterialStore.rotateOnFirstRun(tempDir, "jproxy-mitm");

        assertTrue(rotated);
        assertFalse(Files.exists(p12));
        assertFalse(Files.exists(pem));
        assertTrue(Files.exists(tempDir.resolve("jproxy-ca-v2.marker")));
    }

    @Test
    void doesNotRotateAfterMarkerExists() throws Exception {
        Path marker = tempDir.resolve("jproxy-ca-v2.marker");
        Path p12 = tempDir.resolve("jproxy-mitm.p12");
        Path pem = tempDir.resolve("jproxy-mitm.pem");
        Files.writeString(marker, "1", StandardCharsets.UTF_8);
        Files.writeString(p12, "existing", StandardCharsets.UTF_8);
        Files.writeString(pem, "existing", StandardCharsets.UTF_8);

        boolean rotated = CaMaterialStore.rotateOnFirstRun(tempDir, "jproxy-mitm");

        assertFalse(rotated);
        assertTrue(Files.exists(p12));
        assertTrue(Files.exists(pem));
    }
}
