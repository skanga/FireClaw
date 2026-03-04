package com.jproxy.server.mitm;

import com.jproxy.server.config.ConfigData;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.UserPrincipal;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

public final class CaPasswordResolver {
    static final String PASSWORD_FILE_NAME = ".jproxy-ca-password";
    static final String LEGACY_DEFAULT_PASSWORD = "changeit";
    private static final int GENERATED_PASSWORD_BYTES = 32;
    private static final String KEY_STORE_FILE_EXTENSION = ".p12";
    private static final String PEM_FILE_EXTENSION = ".pem";
    private static final Logger LOGGER = LoggerFactory.getLogger(CaPasswordResolver.class);

    private CaPasswordResolver() {
    }

    public static String resolve(ConfigData configData) throws IOException {
        if (configData == null) {
            throw new IllegalArgumentException("configData must not be null");
        }
        String configuredPassword = normalize(configData.caPassword());
        if (configuredPassword != null) {
            if (LEGACY_DEFAULT_PASSWORD.equals(configuredPassword)) {
                LOGGER.warn("Configured CA password uses insecure legacy default '{}'; set a unique secret", LEGACY_DEFAULT_PASSWORD);
            }
            return configuredPassword;
        }

        Files.createDirectories(configData.certDir());
        Path passwordFile = configData.certDir().resolve(PASSWORD_FILE_NAME);

        String persistedPassword = readPassword(passwordFile);
        if (persistedPassword != null) {
            if (managedPasswordMatchesKeystore(configData.certDir(), configData.caAlias(), persistedPassword)) {
                return persistedPassword;
            }
            LOGGER.warn("Managed CA password does not match existing keystore for alias '{}'; rotating CA material", configData.caAlias());
            Files.deleteIfExists(passwordFile);
        }

        rotateLegacyCaArtifacts(configData.certDir(), configData.caAlias());

        String generatedPassword = generatePassword();
        try {
            writePassword(passwordFile, generatedPassword);
            LOGGER.info("Generated and persisted CA password at {}", passwordFile.toAbsolutePath());
            return generatedPassword;
        } catch (FileAlreadyExistsException ignored) {
            String racedPassword = readPassword(passwordFile);
            if (racedPassword != null) {
                return racedPassword;
            }
            throw new IOException("CA password file exists but contains no usable password: " + passwordFile.toAbsolutePath());
        }
    }

    private static String readPassword(Path passwordFile) throws IOException {
        if (!Files.exists(passwordFile)) {
            return null;
        }
        String password = normalize(Files.readString(passwordFile, StandardCharsets.UTF_8));
        if (password == null) {
            LOGGER.warn("CA password file {} is blank; generating a new password", passwordFile.toAbsolutePath());
        }
        return password;
    }

    private static void rotateLegacyCaArtifacts(Path certDir, String alias) throws IOException {
        Path keystore = certDir.resolve(alias + KEY_STORE_FILE_EXTENSION);
        Path pem = certDir.resolve(alias + PEM_FILE_EXTENSION);
        boolean deletedKeystore = Files.deleteIfExists(keystore);
        boolean deletedPem = Files.deleteIfExists(pem);
        if (deletedKeystore || deletedPem) {
            LOGGER.warn("Removed existing CA material for alias '{}' because no managed password was available; a new CA will be generated",
                    alias);
        }
    }

    private static boolean managedPasswordMatchesKeystore(Path certDir, String alias, String password) {
        Path keystorePath = certDir.resolve(alias + KEY_STORE_FILE_EXTENSION);
        if (!Files.exists(keystorePath)) {
            return true;
        }
        try (var in = Files.newInputStream(keystorePath)) {
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            keyStore.load(in, password.toCharArray());
            return true;
        } catch (IOException | GeneralSecurityException e) {
            return false;
        }
    }

    private static String generatePassword() {
        byte[] bytes = new byte[GENERATED_PASSWORD_BYTES];
        SecureRandomHolder.INSTANCE.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static void writePassword(Path passwordFile, String password) throws IOException {
        Files.writeString(passwordFile, password, StandardCharsets.UTF_8, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        lockDownFilePermissions(passwordFile);
    }

    private static void lockDownFilePermissions(Path passwordFile) {
        Set<PosixFilePermission> ownerReadWrite = EnumSet.of(
                PosixFilePermission.OWNER_READ,
                PosixFilePermission.OWNER_WRITE
        );
        if (Files.getFileAttributeView(passwordFile, PosixFileAttributeView.class) != null) {
            try {
                Files.setPosixFilePermissions(passwordFile, ownerReadWrite);
                return;
            } catch (IOException | UnsupportedOperationException e) {
                LOGGER.warn("Unable to apply POSIX owner-only permissions to {} ({})",
                        passwordFile.toAbsolutePath(), e.getMessage());
            }
        }

        AclFileAttributeView aclView = Files.getFileAttributeView(passwordFile, AclFileAttributeView.class);
        if (aclView != null) {
            try {
                UserPrincipal owner = Files.getOwner(passwordFile);
                AclEntry ownerFullControl = AclEntry.newBuilder()
                        .setType(AclEntryType.ALLOW)
                        .setPrincipal(owner)
                        .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                        .build();
                aclView.setAcl(List.of(ownerFullControl));
                return;
            } catch (IOException | UnsupportedOperationException e) {
                LOGGER.warn("Unable to apply owner-only ACL permissions to {} ({})",
                        passwordFile.toAbsolutePath(), e.getMessage());
            }
        }

        File file = passwordFile.toFile();
        boolean permissionSet = file.setReadable(false, false)
                && file.setWritable(false, false)
                && file.setExecutable(false, false)
                && file.setReadable(true, true)
                && file.setWritable(true, true);
        if (!permissionSet) {
            LOGGER.warn("Unable to restrict permissions for CA password file {}", passwordFile.toAbsolutePath());
        }
    }

    private static String normalize(String value) {
        if (value == null) {
            return null;
        }
        String normalized = value.strip();
        return normalized.isEmpty() ? null : normalized;
    }

    private static final class SecureRandomHolder {
        private static final SecureRandom INSTANCE = new SecureRandom();
    }
}
