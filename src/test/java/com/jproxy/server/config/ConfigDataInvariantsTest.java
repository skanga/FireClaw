package com.jproxy.server.config;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ConfigDataInvariantsTest {
    @Test
    void constructorClampsNumericLowerBoundsAndOverlap() {
        ConfigData config = ConfigData.defaults().toBuilder()
                .maxConcurrentConnections(0)
                .maxScanBytes(-1)
                .scanOverlapBytes(999)
                .appLogMaxBytes(0)
                .appLogBackups(0)
                .threatLogMaxBytes(0)
                .threatLogBackups(0)
                .build();

        assertEquals(1, config.maxConcurrentConnections());
        assertEquals(0, config.maxScanBytes());
        assertEquals(0, config.scanOverlapBytes());
        assertEquals(1L, config.appLogMaxBytes());
        assertEquals(1, config.appLogBackups());
        assertEquals(1L, config.threatLogMaxBytes());
        assertEquals(1, config.threatLogBackups());
    }

    @Test
    void constructorDefaultsBlankCertificateMetadata() {
        ConfigData config = ConfigData.defaults().toBuilder()
                .caAlias(" ")
                .caPassword(" ")
                .caOrganization(" ")
                .caOrganizationalUnitName(" ")
                .certOrganization(" ")
                .certOrganizationalUnitName(" ")
                .build();

        assertEquals(ConfigData.DEFAULT_CA_ALIAS, config.caAlias());
        assertEquals(ConfigData.DEFAULT_CA_PASSWORD, config.caPassword());
        assertEquals(ConfigData.DEFAULT_CA_ORGANIZATION, config.caOrganization());
        assertEquals(ConfigData.DEFAULT_CA_ORG_UNIT, config.caOrganizationalUnitName());
        assertEquals(ConfigData.DEFAULT_CERT_ORGANIZATION, config.certOrganization());
        assertEquals(ConfigData.DEFAULT_CERT_ORG_UNIT, config.certOrganizationalUnitName());
    }

    @Test
    void rejectsInvalidHttpProxyPort() {
        IllegalArgumentException thrown = assertThrows(
                IllegalArgumentException.class,
                () -> ConfigData.defaults().toBuilder().port(65_536).build()
        );
        assertTrue(thrown.getMessage().contains("http_proxy_port"));
    }

    @Test
    void rejectsInvalidGatewayLocalPort() {
        IllegalArgumentException thrown = assertThrows(
                IllegalArgumentException.class,
                () -> ConfigData.defaults().toBuilder().gatewayLocalPort(-1).build()
        );
        assertTrue(thrown.getMessage().contains("gateway_local_port"));
    }

    @Test
    void rejectsInvalidGatewayTargetPort() {
        IllegalArgumentException thrown = assertThrows(
                IllegalArgumentException.class,
                () -> ConfigData.defaults().toBuilder().gatewayTargetPort(70_000).build()
        );
        assertTrue(thrown.getMessage().contains("gateway_target_port"));
    }

    @Test
    void toBuilderRoundTripPreservesValues() {
        ConfigData source = ConfigData.defaults().toBuilder()
                .port(9000)
                .gatewayLocalPort(19090)
                .gatewayTargetPort(19091)
                .maxConcurrentConnections(42)
                .maxScanBytes(2048)
                .scanOverlapBytes(128)
                .build();

        ConfigData copy = source.toBuilder().build();

        assertEquals(source, copy);
    }
}
