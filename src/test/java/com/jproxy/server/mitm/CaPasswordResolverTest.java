package com.jproxy.server.mitm;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.jproxy.server.config.ConfigData;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CaPasswordResolverTest {
    @TempDir
    Path tempDir;

    @Test
    void resolveReturnsConfiguredPasswordWithoutWritingFile() throws Exception {
        ConfigData configData = ConfigData.defaults().toBuilder()
                .certDir(tempDir)
                .caPassword("super-secret")
                .build();

        String resolved = CaPasswordResolver.resolve(configData);

        assertEquals("super-secret", resolved);
        assertFalse(Files.exists(tempDir.resolve(CaPasswordResolver.PASSWORD_FILE_NAME)));
    }

    @Test
    void resolveGeneratesAndPersistsPasswordWhenNotConfigured() throws Exception {
        ConfigData configData = ConfigData.defaults().toBuilder()
                .certDir(tempDir)
                .caPassword(" ")
                .build();

        String first = CaPasswordResolver.resolve(configData);
        String second = CaPasswordResolver.resolve(configData);

        assertFalse(first.isBlank());
        assertTrue(first.length() >= 40);
        assertEquals(first, second);

        Path passwordFile = tempDir.resolve(CaPasswordResolver.PASSWORD_FILE_NAME);
        assertTrue(Files.exists(passwordFile));
        assertEquals(first, Files.readString(passwordFile, StandardCharsets.UTF_8).strip());
    }

    @Test
    void resolveUsesExistingPasswordFileWhenPresent() throws Exception {
        Path passwordFile = tempDir.resolve(CaPasswordResolver.PASSWORD_FILE_NAME);
        Files.writeString(passwordFile, "persisted-secret\n", StandardCharsets.UTF_8);

        ConfigData configData = ConfigData.defaults().toBuilder()
                .certDir(tempDir)
                .caPassword("")
                .build();

        String resolved = CaPasswordResolver.resolve(configData);

        assertEquals("persisted-secret", resolved);
    }

    @Test
    void resolveWarnsWhenLegacyDefaultPasswordIsConfigured() throws Exception {
        ListAppender<ILoggingEvent> appender = attachAppender();
        try {
            ConfigData configData = ConfigData.defaults().toBuilder()
                    .certDir(tempDir)
                    .caPassword(CaPasswordResolver.LEGACY_DEFAULT_PASSWORD)
                    .build();

            String resolved = CaPasswordResolver.resolve(configData);

            assertEquals(CaPasswordResolver.LEGACY_DEFAULT_PASSWORD, resolved);
            assertTrue(appender.list.stream()
                    .anyMatch(event -> event.getLevel() == Level.WARN
                            && event.getFormattedMessage().contains(CaPasswordResolver.LEGACY_DEFAULT_PASSWORD)));
        } finally {
            detachAppender(appender);
        }
    }

    @Test
    void resolveRotatesLegacyCaArtifactsWhenGeneratingManagedPassword() throws Exception {
        Path staleP12 = tempDir.resolve("jproxy-mitm.p12");
        Path stalePem = tempDir.resolve("jproxy-mitm.pem");
        Files.writeString(staleP12, "stale-p12", StandardCharsets.UTF_8);
        Files.writeString(stalePem, "stale-pem", StandardCharsets.UTF_8);

        ConfigData configData = ConfigData.defaults().toBuilder()
                .certDir(tempDir)
                .caAlias("jproxy-mitm")
                .caPassword("")
                .build();

        String resolved = CaPasswordResolver.resolve(configData);

        assertFalse(resolved.isBlank());
        assertFalse(Files.exists(staleP12));
        assertFalse(Files.exists(stalePem));
    }

    @Test
    void resolveReplacesManagedPasswordWhenKeystorePasswordMismatches() throws Exception {
        Path keystore = tempDir.resolve("jproxy-mitm.p12");
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(null, null);
        try (var outputStream = Files.newOutputStream(keystore)) {
            keyStore.store(outputStream, "old-password".toCharArray());
        }

        Path passwordFile = tempDir.resolve(CaPasswordResolver.PASSWORD_FILE_NAME);
        Files.writeString(passwordFile, "new-password", StandardCharsets.UTF_8);

        ConfigData configData = ConfigData.defaults().toBuilder()
                .certDir(tempDir)
                .caAlias("jproxy-mitm")
                .caPassword("")
                .build();

        String resolved = CaPasswordResolver.resolve(configData);

        assertNotEquals("new-password", resolved);
        assertFalse(Files.exists(keystore));
        assertEquals(resolved, Files.readString(passwordFile, StandardCharsets.UTF_8).strip());
    }

    private static ListAppender<ILoggingEvent> attachAppender() {
        Logger logger = (Logger) LoggerFactory.getLogger(CaPasswordResolver.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        return appender;
    }

    private static void detachAppender(ListAppender<ILoggingEvent> appender) {
        Logger logger = (Logger) LoggerFactory.getLogger(CaPasswordResolver.class);
        logger.detachAppender(appender);
        appender.stop();
    }
}
