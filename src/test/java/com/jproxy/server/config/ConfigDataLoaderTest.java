package com.jproxy.server.config;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.LoggerFactory;

import java.lang.reflect.RecordComponent;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ConfigDataLoaderTest {
    @TempDir
    Path tempDir;

    @Test
    void loadsDefaultsWhenNoConfigPathProvided() throws Exception {
        ConfigData configData = ConfigLoader.load(null);
        assertEquals(8888, configData.port());
        assertTrue(configData.mitmEnabled());
        assertFalse(configData.insecureUpstreamTls());
        assertEquals(ConfigData.DEFAULT_SCAN_OVERLAP_BYTES, configData.scanOverlapBytes());
        assertEquals("jproxy-mitm", configData.caAlias());
        assertTrue(configData.caPassword().isBlank());
        assertEquals("JProxy", configData.caOrganization());
        assertEquals("MITM CA", configData.caOrganizationalUnitName());
        assertEquals("JProxy", configData.certOrganization());
        assertEquals("Intercepting Proxy CA", configData.certOrganizationalUnitName());
    }

    @Test
    void nonObjectJsonPayloadFallsBackToDefaults() throws Exception {
        Path configFile = tempDir.resolve("config-non-object.json");
        Files.writeString(configFile, "[1,2,3]", StandardCharsets.UTF_8);

        ConfigData configData = ConfigLoader.load(configFile);

        assertEquals(ConfigData.defaults(), configData);
    }

    @Test
    void configRecordIncludesGatewayAndToggleFields() {
        Set<String> fieldNames = Arrays.stream(ConfigData.class.getRecordComponents())
                .map(RecordComponent::getName)
                .collect(Collectors.toSet());

        assertTrue(fieldNames.contains("gatewayLocalPort"));
        assertTrue(fieldNames.contains("gatewayTargetPort"));
        assertTrue(fieldNames.contains("enableHttpProxy"));
        assertTrue(fieldNames.contains("enableGatewayProxy"));
        assertTrue(fieldNames.contains("allowRemoteClients"));
        assertTrue(fieldNames.contains("insecureUpstreamTls"));
        assertTrue(fieldNames.contains("maxConcurrentConnections"));
        assertTrue(fieldNames.contains("caAlias"));
        assertTrue(fieldNames.contains("caPassword"));
        assertTrue(fieldNames.contains("caOrganization"));
        assertTrue(fieldNames.contains("caOrganizationalUnitName"));
        assertTrue(fieldNames.contains("certOrganization"));
        assertTrue(fieldNames.contains("certOrganizationalUnitName"));
        assertTrue(fieldNames.contains("appLogMaxBytes"));
        assertTrue(fieldNames.contains("appLogBackups"));
        assertTrue(fieldNames.contains("threatLogMaxBytes"));
        assertTrue(fieldNames.contains("threatLogBackups"));
        assertTrue(fieldNames.contains("scanOverlapBytes"));
        assertTrue(fieldNames.contains("requestRewriteRules"));
    }

    @Test
    void loadsAndOverridesFromJsonFile() throws Exception {
        Path configFile = tempDir.resolve("config.json");
        Files.writeString(configFile, """
                {
                  "http_proxy_port": 9999,
                  "gateway_local_port": 19090,
                  "gateway_target_port": 19091,
                  "enable_http_proxy": false,
                  "enable_gateway_proxy": false,
                  "allow_remote_clients": true,
                  "log_dir": "build/custom-log-dir",
                  "ca_alias": "my-custom-ca",
                  "ca_password": "super-secret",
                  "ca_organization": "MyOrg",
                  "ca_organizational_unit_name": "Security Team",
                  "cert_organization": "MyOrg Cert",
                  "cert_organizational_unit_name": "MITM Unit",
                  "enable_mitm": false,
                  "insecure_upstream_tls": true,
                  "max_concurrent_connections": 77,
                  "max_scan_bytes": 1024,
                  "scan_overlap_bytes": 48,
                  "app_log_max_bytes": 4567,
                  "app_log_backups": 9,
                  "threat_log_max_bytes": 2345,
                  "threat_log_backups": 8,
                  "enable_ssh_watcher": false
                }
                """, StandardCharsets.UTF_8);

        ConfigData configData = ConfigLoader.load(configFile);
        assertEquals(9999, configData.port());
        assertEquals(19090, configData.gatewayLocalPort());
        assertEquals(19091, configData.gatewayTargetPort());
        assertFalse(configData.enableHttpProxy());
        assertFalse(configData.enableGatewayProxy());
        assertTrue(configData.allowRemoteClients());
        assertEquals(Path.of("build/custom-log-dir"), configData.logDir());
        assertEquals("my-custom-ca", configData.caAlias());
        assertEquals("super-secret", configData.caPassword());
        assertEquals("MyOrg", configData.caOrganization());
        assertEquals("Security Team", configData.caOrganizationalUnitName());
        assertEquals("MyOrg Cert", configData.certOrganization());
        assertEquals("MITM Unit", configData.certOrganizationalUnitName());
        assertFalse(configData.mitmEnabled());
        assertTrue(configData.insecureUpstreamTls());
        assertEquals(77, configData.maxConcurrentConnections());
        assertEquals(1024, configData.maxScanBytes());
        assertEquals(48, configData.scanOverlapBytes());
        assertEquals(4567, configData.appLogMaxBytes());
        assertEquals(9, configData.appLogBackups());
        assertEquals(2345, configData.threatLogMaxBytes());
        assertEquals(8, configData.threatLogBackups());
        assertFalse(configData.sshWatcherEnabled());
    }

    @Test
    void loadsRequestRewriteRulesFromJsonFile() throws Exception {
        Path configFile = tempDir.resolve("config-rewrites.json");
        Files.writeString(configFile, """
                {
                  "request_rewrite_rules": [
                    {
                      "id": "inject-demo",
                      "enabled": true,
                      "when": {
                        "stages": ["request"],
                        "methods": ["GET"],
                        "host_regex": "example\\\\.test",
                        "path_regex": "^/api"
                      },
                      "actions": [
                        {"type": "header", "name": "X-Demo", "value": "1", "mode": "overwrite"},
                        {"type": "query_param", "name": "trace", "value": "abc", "mode": "append"}
                      ]
                    }
                  ]
                }
                """, StandardCharsets.UTF_8);

        ConfigData configData = ConfigLoader.load(configFile);
        List<RequestRewriteRule> rules = configData.requestRewriteRules();
        assertEquals(1, rules.size());

        RequestRewriteRule rule = rules.getFirst();
        assertEquals("inject-demo", rule.id());
        assertTrue(rule.enabled());
        assertEquals(Set.of(RewriteStage.REQUEST), rule.when().stages());
        assertEquals(Set.of("GET"), rule.when().methods());
        assertEquals("example\\.test", rule.when().hostRegex());
        assertEquals("^/api", rule.when().pathRegex());
        assertEquals(2, rule.actions().size());
        assertEquals(RewriteActionType.HEADER, rule.actions().get(0).type());
        assertEquals(RewriteMode.APPEND, rule.actions().get(1).mode());
    }

    @Test
    void rewriteRuleWithoutWhenDefaultsToAllStages() throws Exception {
        Path configFile = tempDir.resolve("config-rewrites-no-when.json");
        Files.writeString(configFile, """
                {
                  "request_rewrite_rules": [
                    {
                      "id": "no-when",
                      "actions": [
                        {"type": "header", "name": "X-Demo", "value": "1", "mode": "overwrite"}
                      ]
                    }
                  ]
                }
                """, StandardCharsets.UTF_8);

        ConfigData configData = ConfigLoader.load(configFile);
        List<RequestRewriteRule> rules = configData.requestRewriteRules();
        assertEquals(1, rules.size());
        assertEquals(Set.of(RewriteStage.values()), rules.getFirst().when().stages());
        assertTrue(rules.getFirst().when().methods().isEmpty());
    }

    @Test
    void invalidRewriteRulesPayloadFallsBackToExistingRules() throws Exception {
        Path configFile = tempDir.resolve("config-rewrites-invalid-payload.json");
        Files.writeString(configFile, """
                {
                  "request_rewrite_rules": {}
                }
                """, StandardCharsets.UTF_8);

        ConfigData configData = ConfigLoader.load(configFile);

        assertEquals(ConfigData.DEFAULT_REQUEST_REWRITE_RULES, configData.requestRewriteRules());
    }

    @Test
    void rewriteRuleWithNoValidActionsIsSkipped() throws Exception {
        Path configFile = tempDir.resolve("config-rewrites-no-valid-actions.json");
        Files.writeString(configFile, """
                {
                  "request_rewrite_rules": [
                    {
                      "id": "skip-me",
                      "when": true,
                      "actions": [
                        {"value": "missing type and name"}
                      ]
                    }
                  ]
                }
                """, StandardCharsets.UTF_8);

        ConfigData configData = ConfigLoader.load(configFile);

        assertTrue(configData.requestRewriteRules().isEmpty());
    }

    @Test
    void invalidRewriteStagesDoNotDefaultToBothStages() throws Exception {
        Path configFile = tempDir.resolve("config-rewrites-invalid-stage.json");
        Files.writeString(configFile, """
                {
                  "request_rewrite_rules": [
                    {
                      "id": "bad-stage",
                      "when": {
                        "stages": ["not_a_stage"]
                      },
                      "actions": [
                        {"type": "header", "name": "X-Bad", "value": "1", "mode": "overwrite"}
                      ]
                    }
                  ]
                }
                """, StandardCharsets.UTF_8);

        ConfigData configData = ConfigLoader.load(configFile);
        List<RequestRewriteRule> rules = configData.requestRewriteRules();
        assertEquals(1, rules.size());
        assertTrue(rules.getFirst().when().stages().isEmpty(), "invalid stages should not widen to all stages");
    }

    @Test
    void parsesEscapedStringValuesWithRealJsonParser() throws Exception {
        Path configFile = tempDir.resolve("config-escaped.json");
        Files.writeString(configFile, """
                {
                  "ca_common_name": "JProxy \\"Prod\\" CA",
                  "log_dir": "build\\\\json-log"
                }
                """, StandardCharsets.UTF_8);

        ConfigData configData = ConfigLoader.load(configFile);
        assertEquals("JProxy \"Prod\" CA", configData.caCommonName());
        assertEquals(Path.of("build\\json-log"), configData.logDir());
    }

    @Test
    void logsWarningsForInvalidNumericStringValues() throws Exception {
        Path configFile = tempDir.resolve("config-invalid-numeric-string.json");
        Files.writeString(configFile, """
                {
                  "http_proxy_port": "not-an-int",
                  "idle_timeout_ms": "not-a-long"
                }
                """, StandardCharsets.UTF_8);

        ListAppender<ILoggingEvent> appender = attachConfigLoaderAppender();
        try {
            ConfigData defaults = ConfigData.defaults();
            ConfigData configData = ConfigLoader.load(configFile);

            assertEquals(defaults.port(), configData.port());
            assertEquals(defaults.idleTimeout(), configData.idleTimeout());

            assertTrue(hasWarn(appender, "http_proxy_port", "not-an-int"));
            assertTrue(hasWarn(appender, "idle_timeout_ms", "not-a-long"));
        } finally {
            detachConfigLoaderAppender(appender);
        }
    }

    @Test
    void logsWarningsForInvalidNumericTypes() throws Exception {
        Path configFile = tempDir.resolve("config-invalid-numeric-type.json");
        Files.writeString(configFile, """
                {
                  "http_proxy_port": true,
                  "idle_timeout_ms": {}
                }
                """, StandardCharsets.UTF_8);

        ListAppender<ILoggingEvent> appender = attachConfigLoaderAppender();
        try {
            ConfigData defaults = ConfigData.defaults();
            ConfigData configData = ConfigLoader.load(configFile);

            assertEquals(defaults.port(), configData.port());
            assertEquals(defaults.idleTimeout(), configData.idleTimeout());

            assertTrue(hasWarn(appender, "http_proxy_port", "true"));
            assertTrue(hasWarn(appender, "idle_timeout_ms", "{}"));
        } finally {
            detachConfigLoaderAppender(appender);
        }
    }

    @Test
    void invalidJsonBooleanStringsFallBackToExistingValues() throws Exception {
        Path configFile = tempDir.resolve("config-invalid-bool-string.json");
        Files.writeString(configFile, """
                {
                  "enable_http_proxy": "not-a-bool",
                  "enable_mitm": "totally-not-a-bool"
                }
                """, StandardCharsets.UTF_8);

        ConfigData configData = ConfigLoader.load(configFile);

        assertTrue(configData.enableHttpProxy());
        assertTrue(configData.mitmEnabled());
    }

    @Test
    void invalidJsonPathFallsBackToExistingValue() throws Exception {
        Path configFile = tempDir.resolve("config-invalid-path.json");
        Files.writeString(configFile, "{\"log_dir\":\"bad\\u0000path\"}", StandardCharsets.UTF_8);

        ConfigData configData = ConfigLoader.load(configFile);
        assertNotNull(configData);
        assertEquals(ConfigData.defaults().logDir(), configData.logDir());
    }

    @Test
    void nonPositiveSshPollIntervalFallsBackToDefaultForJsonAndEnv() throws Exception {
        Path configFile = tempDir.resolve("config-non-positive-ssh-poll.json");
        Files.writeString(configFile, """
                {
                  "ssh_poll_interval": 0
                }
                """, StandardCharsets.UTF_8);

        ConfigData fromJson = ConfigLoader.load(configFile);
        ConfigData fromEnv = ConfigLoader.load((Path) null, Map.of("JPROXY_SSH_POLL_INTERVAL", "-3"));

        assertEquals(ConfigData.DEFAULT_SSH_POLL_INTERVAL, fromJson.sshPollInterval());
        assertEquals(ConfigData.DEFAULT_SSH_POLL_INTERVAL, fromEnv.sshPollInterval());
    }

    private static ListAppender<ILoggingEvent> attachConfigLoaderAppender() {
        Logger logger = (Logger) LoggerFactory.getLogger(ConfigLoader.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        return appender;
    }

    private static void detachConfigLoaderAppender(ListAppender<ILoggingEvent> appender) {
        Logger logger = (Logger) LoggerFactory.getLogger(ConfigLoader.class);
        logger.detachAppender(appender);
        appender.stop();
    }

    private static boolean hasWarn(ListAppender<ILoggingEvent> appender, String key, String value) {
        return appender.list.stream()
                .filter(event -> event.getLevel() == Level.WARN)
                .map(ILoggingEvent::getFormattedMessage)
                .anyMatch(message -> message.contains(key) && message.contains(value));
    }

    @Test
    void appliesJproxyEnvironmentOverrides() throws Exception {
        ConfigData configData = ConfigLoader.load((Path) null, Map.of(
                "JPROXY_HTTP_PROXY_PORT", "9191",
                "JPROXY_ENABLE_GATEWAY_PROXY", "false",
                "JPROXY_LOG_DIR", "build/env-log-dir",
                "JPROXY_IDLE_TIMEOUT_MS", "45000"
        ));

        assertEquals(9191, configData.port());
        assertFalse(configData.enableGatewayProxy());
        assertEquals(Path.of("build/env-log-dir"), configData.logDir());
        assertEquals(45_000, configData.idleTimeout().toMillis());
    }

    @Test
    void blankEnvironmentOverrideValuesAreIgnored() throws Exception {
        Path configFile = tempDir.resolve("config-env-blank.json");
        Files.writeString(configFile, """
                {
                  "http_proxy_port": 8123
                }
                """, StandardCharsets.UTF_8);

        ConfigData configData = ConfigLoader.load(configFile, Map.of(
                "JPROXY_HTTP_PROXY_PORT", "   "
        ));

        assertEquals(8123, configData.port());
    }

    @Test
    void environmentOverridesTakePrecedenceOverJsonValues() throws Exception {
        Path configFile = tempDir.resolve("config-env-precedence.json");
        Files.writeString(configFile, """
                {
                  "http_proxy_port": 8080,
                  "enable_gateway_proxy": true
                }
                """, StandardCharsets.UTF_8);

        ConfigData configData = ConfigLoader.load(configFile, Map.of(
                "JPROXY_HTTP_PROXY_PORT", "9999",
                "JPROXY_ENABLE_GATEWAY_PROXY", "false"
        ));

        assertEquals(9999, configData.port());
        assertFalse(configData.enableGatewayProxy());
    }

    @Test
    void invalidEnvironmentOverridesFallBackToExistingValues() throws Exception {
        Path configFile = tempDir.resolve("config-env-invalid.json");
        Files.writeString(configFile, """
                {
                  "http_proxy_port": 7777
                }
                """, StandardCharsets.UTF_8);

        ConfigData configData = ConfigLoader.load(configFile, Map.of(
                "JPROXY_HTTP_PROXY_PORT", "not-a-number",
                "JPROXY_ENABLE_GATEWAY_PROXY", "not-a-bool"
        ));

        assertEquals(7777, configData.port());
        assertTrue(configData.enableGatewayProxy());
    }

    @Test
    void rejectsOutOfRangePortValuesFromConfigFile() throws Exception {
        Path configFile = tempDir.resolve("config-invalid-port-range.json");
        Files.writeString(configFile, """
                {
                  "http_proxy_port": 70000
                }
                """, StandardCharsets.UTF_8);

        IllegalArgumentException thrown = assertThrows(
                IllegalArgumentException.class,
                () -> ConfigLoader.load(configFile)
        );
        assertTrue(thrown.getMessage().contains("http_proxy_port"));
        assertTrue(thrown.getMessage().contains("70000"));
    }

    @Test
    void rejectsOutOfRangePortValuesFromEnvironmentOverrides() {
        IllegalArgumentException thrown = assertThrows(
                IllegalArgumentException.class,
                () -> ConfigLoader.load((Path) null, Map.of("JPROXY_GATEWAY_LOCAL_PORT", "-1"))
        );
        assertTrue(thrown.getMessage().contains("gateway_local_port"));
        assertTrue(thrown.getMessage().contains("-1"));
    }

    @Test
    void withMitmEnabledOnlyChangesMitmField() throws Exception {
        ConfigData before = ConfigData.defaults();
        ConfigData after = before.withMitmEnabled(false);

        assertOnlyFieldChanged(before, after, "mitmEnabled");
    }

    @Test
    void withInsecureUpstreamTlsOnlyChangesInsecureField() throws Exception {
        ConfigData before = ConfigData.defaults();
        ConfigData after = before.withInsecureUpstreamTls(true);

        assertOnlyFieldChanged(before, after, "insecureUpstreamTls");
    }

    private static void assertOnlyFieldChanged(ConfigData before, ConfigData after, String changedField) throws Exception {
        for (RecordComponent component : ConfigData.class.getRecordComponents()) {
            String name = component.getName();
            Object beforeValue = component.getAccessor().invoke(before);
            Object afterValue = component.getAccessor().invoke(after);
            if (name.equals(changedField)) {
                assertFalse(Objects.equals(beforeValue, afterValue), "expected field to change: " + name);
            } else {
                assertEquals(beforeValue, afterValue, "unexpected field changed: " + name);
            }
        }
    }
}
