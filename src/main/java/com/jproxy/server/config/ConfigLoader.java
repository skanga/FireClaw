package com.jproxy.server.config;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public final class ConfigLoader {
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final Logger LOGGER = LoggerFactory.getLogger(ConfigLoader.class);

    private ConfigLoader() {
    }

    public static ConfigData load(Path configPath) throws IOException {
        return load(configPath, System.getenv());
    }

    static ConfigData load(Path configPath, Map<String, String> environment) throws IOException {
        ConfigData fromFile = loadFromFile(configPath);
        return applyEnvironmentOverrides(fromFile, environment == null ? Map.of() : environment);
    }

    private static ConfigData loadFromFile(Path configPath) throws IOException {
        ConfigData defaults = ConfigData.defaults();
        if (configPath == null) {
            return defaults;
        }
        String json = Files.readString(configPath, StandardCharsets.UTF_8);
        JsonNode values = OBJECT_MAPPER.readTree(json);
        if (values == null || !values.isObject()) {
            return defaults;
        }

        // Parse each field independently so invalid user input falls back per-key
        // instead of failing the whole configuration load.
        return defaults.toBuilder()
                .port(intValue(values, "http_proxy_port", defaults.port()))
                .gatewayLocalPort(intValue(values, "gateway_local_port", defaults.gatewayLocalPort()))
                .gatewayTargetPort(intValue(values, "gateway_target_port", defaults.gatewayTargetPort()))
                .enableHttpProxy(boolValue(values, "enable_http_proxy", defaults.enableHttpProxy()))
                .enableGatewayProxy(boolValue(values, "enable_gateway_proxy", defaults.enableGatewayProxy()))
                .allowRemoteClients(boolValue(values, "allow_remote_clients", defaults.allowRemoteClients()))
                .maxConcurrentConnections(intValue(values, "max_concurrent_connections", defaults.maxConcurrentConnections()))
                .certDir(pathValue(values, "cert_dir", defaults.certDir()))
                .caCommonName(stringValue(values, "ca_common_name", defaults.caCommonName()))
                .caAlias(stringValue(values, "ca_alias", defaults.caAlias()))
                .caPassword(stringValue(values, "ca_password", defaults.caPassword()))
                .caOrganization(stringValue(values, "ca_organization", defaults.caOrganization()))
                .caOrganizationalUnitName(stringValue(values, "ca_organizational_unit_name", defaults.caOrganizationalUnitName()))
                .certOrganization(stringValue(values, "cert_organization", defaults.certOrganization()))
                .certOrganizationalUnitName(stringValue(values, "cert_organizational_unit_name", defaults.certOrganizationalUnitName()))
                .idleTimeout(Duration.ofMillis(longValue(values, "idle_timeout_ms", defaults.idleTimeout().toMillis())))
                .connectTimeout(Duration.ofMillis(longValue(values, "connect_timeout_ms", defaults.connectTimeout().toMillis())))
                .logLevel(stringValue(values, "log_level", defaults.logLevel()))
                .logDir(pathValue(values, "log_dir", defaults.logDir()))
                .maxScanBytes(intValue(values, "max_scan_bytes", defaults.maxScanBytes()))
                .scanOverlapBytes(intValue(values, "scan_overlap_bytes", defaults.scanOverlapBytes()))
                .dedupWindow(Duration.ofSeconds(longValue(values, "dedup_window_secs", defaults.dedupWindow().toSeconds())))
                .appLogMaxBytes(longValue(values, "app_log_max_bytes", defaults.appLogMaxBytes()))
                .appLogBackups(intValue(values, "app_log_backups", defaults.appLogBackups()))
                .threatLogMaxBytes(longValue(values, "threat_log_max_bytes", defaults.threatLogMaxBytes()))
                .threatLogBackups(intValue(values, "threat_log_backups", defaults.threatLogBackups()))
                .mitmEnabled(boolValue(values, "enable_mitm", defaults.mitmEnabled()))
                .insecureUpstreamTls(boolValue(values, "insecure_upstream_tls", defaults.insecureUpstreamTls()))
                .requestRewriteRules(rewriteRulesValue(values, "request_rewrite_rules", defaults.requestRewriteRules()))
                .sshWatcherEnabled(boolValue(values, "enable_ssh_watcher", defaults.sshWatcherEnabled()))
                .sshPollInterval(Duration.ofSeconds(positiveLongValue(
                        values,
                        "ssh_poll_interval",
                        defaults.sshPollInterval().toSeconds()
                )))
                .build();
    }

    private static ConfigData applyEnvironmentOverrides(ConfigData base, Map<String, String> environment) {
        return base.toBuilder()
                .port(intEnvValue(environment, "http_proxy_port", base.port()))
                .gatewayLocalPort(intEnvValue(environment, "gateway_local_port", base.gatewayLocalPort()))
                .gatewayTargetPort(intEnvValue(environment, "gateway_target_port", base.gatewayTargetPort()))
                .enableHttpProxy(boolEnvValue(environment, "enable_http_proxy", base.enableHttpProxy()))
                .enableGatewayProxy(boolEnvValue(environment, "enable_gateway_proxy", base.enableGatewayProxy()))
                .allowRemoteClients(boolEnvValue(environment, "allow_remote_clients", base.allowRemoteClients()))
                .maxConcurrentConnections(intEnvValue(environment, "max_concurrent_connections", base.maxConcurrentConnections()))
                .certDir(pathEnvValue(environment, "cert_dir", base.certDir()))
                .caCommonName(stringEnvValue(environment, "ca_common_name", base.caCommonName()))
                .caAlias(stringEnvValue(environment, "ca_alias", base.caAlias()))
                .caPassword(stringEnvValue(environment, "ca_password", base.caPassword()))
                .caOrganization(stringEnvValue(environment, "ca_organization", base.caOrganization()))
                .caOrganizationalUnitName(stringEnvValue(environment, "ca_organizational_unit_name", base.caOrganizationalUnitName()))
                .certOrganization(stringEnvValue(environment, "cert_organization", base.certOrganization()))
                .certOrganizationalUnitName(stringEnvValue(environment, "cert_organizational_unit_name", base.certOrganizationalUnitName()))
                .idleTimeout(Duration.ofMillis(longEnvValue(environment, "idle_timeout_ms", base.idleTimeout().toMillis())))
                .connectTimeout(Duration.ofMillis(longEnvValue(environment, "connect_timeout_ms", base.connectTimeout().toMillis())))
                .logLevel(stringEnvValue(environment, "log_level", base.logLevel()))
                .logDir(pathEnvValue(environment, "log_dir", base.logDir()))
                .maxScanBytes(intEnvValue(environment, "max_scan_bytes", base.maxScanBytes()))
                .scanOverlapBytes(intEnvValue(environment, "scan_overlap_bytes", base.scanOverlapBytes()))
                .dedupWindow(Duration.ofSeconds(longEnvValue(environment, "dedup_window_secs", base.dedupWindow().toSeconds())))
                .appLogMaxBytes(longEnvValue(environment, "app_log_max_bytes", base.appLogMaxBytes()))
                .appLogBackups(intEnvValue(environment, "app_log_backups", base.appLogBackups()))
                .threatLogMaxBytes(longEnvValue(environment, "threat_log_max_bytes", base.threatLogMaxBytes()))
                .threatLogBackups(intEnvValue(environment, "threat_log_backups", base.threatLogBackups()))
                .mitmEnabled(boolEnvValue(environment, "enable_mitm", base.mitmEnabled()))
                .insecureUpstreamTls(boolEnvValue(environment, "insecure_upstream_tls", base.insecureUpstreamTls()))
                .sshWatcherEnabled(boolEnvValue(environment, "enable_ssh_watcher", base.sshWatcherEnabled()))
                .sshPollInterval(Duration.ofSeconds(positiveLongEnvValue(
                        environment,
                        "ssh_poll_interval",
                        base.sshPollInterval().toSeconds()
                )))
                .build();
    }

    private static String stringValue(JsonNode values, String key, String fallback) {
        JsonNode node = values.get(key);
        if (node == null || node.isNull()) {
            return fallback;
        }
        if (node.isTextual()) {
            return node.asText();
        }
        return fallback;
    }

    private static Path pathValue(JsonNode values, String key, Path fallback) {
        String value = stringValue(values, key, null);
        if (value == null || value.isBlank()) {
            return fallback;
        }
        try {
            return Path.of(value);
        } catch (RuntimeException e) {
            LOGGER.warn("Invalid path config '{}' value '{}' - using fallback {}", key, value, fallback);
            return fallback;
        }
    }

    private static int intValue(JsonNode values, String key, int fallback) {
        JsonNode node = values.get(key);
        if (node == null || node.isNull()) {
            return fallback;
        }
        if (node.isInt() || node.canConvertToInt()) {
            return node.asInt();
        }
        if (!node.isTextual()) {
            LOGGER.warn("Invalid integer config '{}' value '{}' - using fallback {}", key, node, fallback);
            return fallback;
        }
        String value = node.asText();
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException ignored) {
            LOGGER.warn("Invalid integer config '{}' value '{}' - using fallback {}", key, value, fallback);
            return fallback;
        }
    }

    private static long longValue(JsonNode values, String key, long fallback) {
        JsonNode node = values.get(key);
        if (node == null || node.isNull()) {
            return fallback;
        }
        if (node.isLong() || node.canConvertToLong()) {
            return node.asLong();
        }
        if (!node.isTextual()) {
            LOGGER.warn("Invalid long config '{}' value '{}' - using fallback {}", key, node, fallback);
            return fallback;
        }
        String value = node.asText();
        try {
            return Long.parseLong(value);
        } catch (NumberFormatException ignored) {
            LOGGER.warn("Invalid long config '{}' value '{}' - using fallback {}", key, value, fallback);
            return fallback;
        }
    }

    private static boolean boolValue(JsonNode values, String key, boolean fallback) {
        JsonNode node = values.get(key);
        if (node == null || node.isNull()) {
            return fallback;
        }
        if (node.isBoolean()) {
            return node.asBoolean();
        }
        if (!node.isTextual()) {
            LOGGER.warn("Invalid boolean config '{}' value '{}' - using fallback {}", key, node, fallback);
            return fallback;
        }
        String value = node.asText().trim();
        if ("true".equalsIgnoreCase(value)) {
            return true;
        }
        if ("false".equalsIgnoreCase(value)) {
            return false;
        }
        LOGGER.warn("Invalid boolean config '{}' value '{}' - using fallback {}", key, value, fallback);
        return fallback;
    }

    private static String stringEnvValue(Map<String, String> environment, String key, String fallback) {
        String value = envValue(environment, key);
        return value == null ? fallback : value;
    }

    private static Path pathEnvValue(Map<String, String> environment, String key, Path fallback) {
        String value = envValue(environment, key);
        if (value == null) {
            return fallback;
        }
        try {
            return Path.of(value);
        } catch (RuntimeException e) {
            LOGGER.warn("Invalid path environment override '{}' value '{}' - using fallback {}",
                    envVarName(key), value, fallback);
            return fallback;
        }
    }

    private static int intEnvValue(Map<String, String> environment, String key, int fallback) {
        String value = envValue(environment, key);
        if (value == null) {
            return fallback;
        }
        try {
            return Integer.parseInt(value);
        } catch (NumberFormatException ignored) {
            LOGGER.warn("Invalid integer environment override '{}' value '{}' - using fallback {}",
                    envVarName(key), value, fallback);
            return fallback;
        }
    }

    private static long longEnvValue(Map<String, String> environment, String key, long fallback) {
        String value = envValue(environment, key);
        if (value == null) {
            return fallback;
        }
        try {
            return Long.parseLong(value);
        } catch (NumberFormatException ignored) {
            LOGGER.warn("Invalid long environment override '{}' value '{}' - using fallback {}",
                    envVarName(key), value, fallback);
            return fallback;
        }
    }

    private static long positiveLongValue(JsonNode values, String key, long fallback) {
        long value = longValue(values, key, fallback);
        if (value >= 1L) {
            return value;
        }
        LOGGER.warn("Invalid non-positive config '{}' value '{}' - using fallback {}", key, value, fallback);
        return fallback;
    }

    private static long positiveLongEnvValue(Map<String, String> environment, String key, long fallback) {
        long value = longEnvValue(environment, key, fallback);
        if (value >= 1L) {
            return value;
        }
        LOGGER.warn("Invalid non-positive environment override '{}' value '{}' - using fallback {}",
                envVarName(key), value, fallback);
        return fallback;
    }

    private static boolean boolEnvValue(Map<String, String> environment, String key, boolean fallback) {
        String value = envValue(environment, key);
        if (value == null) {
            return fallback;
        }
        if ("true".equalsIgnoreCase(value)) {
            return true;
        }
        if ("false".equalsIgnoreCase(value)) {
            return false;
        }
        LOGGER.warn("Invalid boolean environment override '{}' value '{}' - using fallback {}",
                envVarName(key), value, fallback);
        return fallback;
    }

    private static String envValue(Map<String, String> environment, String key) {
        String raw = environment.get(envVarName(key));
        if (raw == null) {
            return null;
        }
        String value = raw.trim();
        return value.isEmpty() ? null : value;
    }

    private static String envVarName(String key) {
        return "JPROXY_" + key.toUpperCase(Locale.ROOT);
    }

    private static List<RequestRewriteRule> rewriteRulesValue(JsonNode values, String key, List<RequestRewriteRule> fallback) {
        JsonNode node = values.get(key);
        if (node == null || node.isNull()) {
            return fallback;
        }
        if (!node.isArray()) {
            LOGGER.warn("Invalid rewrite rules config '{}' value '{}' - using fallback", key, node);
            return fallback;
        }

        List<RequestRewriteRule> parsedRules = new ArrayList<>();
        int index = 0;
        for (JsonNode ruleNode : node) {
            index++;
            try {
                RequestRewriteRule parsed = parseRule(ruleNode, index);
                if (parsed != null) {
                    parsedRules.add(parsed);
                }
            } catch (Exception e) {
                LOGGER.warn("Invalid rewrite rule at '{}[{}]' - skipping ({})", key, index - 1, e.getMessage());
            }
        }
        return List.copyOf(parsedRules);
    }

    private static RequestRewriteRule parseRule(JsonNode node, int index) {
        if (node == null || !node.isObject()) {
            LOGGER.warn("Invalid rewrite rule payload at index {} - expected object", index - 1);
            return null;
        }
        String id = stringValue(node, "id", "rule-" + index);
        boolean enabled = boolValue(node, "enabled", true);
        RewriteWhen when = parseWhen(node.get("when"));
        List<RewriteAction> actions = parseActions(node.get("actions"), id);
        if (actions.isEmpty()) {
            LOGGER.warn("Rewrite rule '{}' has no valid actions - skipping", id);
            return null;
        }
        return new RequestRewriteRule(id, enabled, when, actions);
    }

    private static RewriteWhen parseWhen(JsonNode whenNode) {
        if (whenNode == null || whenNode.isNull() || !whenNode.isObject()) {
            return new RewriteWhen(Set.of(RewriteStage.values()), Set.of(), null, null, Map.of());
        }

        Set<RewriteStage> stages = parseStages(whenNode.get("stages"));
        Set<String> methods = parseStringSet(whenNode.get("methods"));
        String hostRegex = stringValue(whenNode, "host_regex", null);
        String pathRegex = stringValue(whenNode, "path_regex", null);
        Map<String, String> headerEquals = parseStringMap(whenNode.get("header_equals"));
        return new RewriteWhen(stages, methods, hostRegex, pathRegex, headerEquals);
    }

    private static Set<RewriteStage> parseStages(JsonNode node) {
        if (node == null || node.isNull()) {
            return Set.of(RewriteStage.values());
        }
        if (!node.isArray()) {
            LOGGER.warn("Invalid rewrite 'stages' value '{}' - ignoring", node);
            return Set.of();
        }
        var builder = new java.util.LinkedHashSet<RewriteStage>();
        for (JsonNode stageNode : node) {
            if (!stageNode.isTextual()) {
                continue;
            }
            String value = stageNode.asText();
            try {
                builder.add(RewriteStage.valueOf(value.trim().toUpperCase(Locale.ROOT)));
            } catch (IllegalArgumentException ignored) {
                LOGGER.warn("Invalid rewrite stage '{}' - ignoring", value);
            }
        }
        return Set.copyOf(builder);
    }

    private static Set<String> parseStringSet(JsonNode node) {
        if (node == null || node.isNull()) {
            return Set.of();
        }
        if (!node.isArray()) {
            LOGGER.warn("Invalid rewrite string-array value '{}' - ignoring", node);
            return Set.of();
        }
        var builder = new java.util.LinkedHashSet<String>();
        for (JsonNode valueNode : node) {
            if (valueNode.isTextual()) {
                String value = valueNode.asText();
                if (!value.isBlank()) {
                    builder.add(value);
                }
            }
        }
        return Set.copyOf(builder);
    }

    private static Map<String, String> parseStringMap(JsonNode node) {
        if (node == null || node.isNull()) {
            return Map.of();
        }
        if (!node.isObject()) {
            LOGGER.warn("Invalid rewrite header_equals value '{}' - ignoring", node);
            return Map.of();
        }
        Map<String, String> values = new HashMap<>();
        node.fields().forEachRemaining(entry -> {
            String key = entry.getKey();
            JsonNode valueNode = entry.getValue();
            if (key != null && !key.isBlank()) {
                values.put(key, valueNode == null || valueNode.isNull() ? "" : valueNode.asText());
            }
        });
        return Map.copyOf(values);
    }

    private static List<RewriteAction> parseActions(JsonNode node, String ruleId) {
        if (node == null || node.isNull() || !node.isArray()) {
            LOGGER.warn("Rewrite rule '{}' has invalid 'actions' payload - expected array", ruleId);
            return List.of();
        }
        List<RewriteAction> actions = new ArrayList<>();
        int index = 0;
        for (JsonNode actionNode : node) {
            index++;
            try {
                RewriteAction action = parseAction(actionNode, ruleId, index);
                if (action != null) {
                    actions.add(action);
                }
            } catch (Exception e) {
                LOGGER.warn("Invalid rewrite action at rule '{}' index {} - skipping ({})", ruleId, index - 1, e.getMessage());
            }
        }
        return List.copyOf(actions);
    }

    private static RewriteAction parseAction(JsonNode node, String ruleId, int index) {
        if (node == null || !node.isObject()) {
            LOGGER.warn("Invalid rewrite action at rule '{}' index {} - expected object", ruleId, index - 1);
            return null;
        }
        String typeRaw = stringValue(node, "type", null);
        String name = stringValue(node, "name", null);
        String value = stringValue(node, "value", "");
        String modeRaw = stringValue(node, "mode", RewriteMode.SET_IF_ABSENT.name().toLowerCase(Locale.ROOT));
        if (typeRaw == null || name == null) {
            LOGGER.warn("Rewrite action missing type/name at rule '{}' index {} - skipping", ruleId, index - 1);
            return null;
        }
        RewriteActionType type = RewriteActionType.valueOf(typeRaw.trim().toUpperCase(Locale.ROOT));
        RewriteMode mode = RewriteMode.valueOf(modeRaw.trim().toUpperCase(Locale.ROOT));
        return new RewriteAction(type, name, value, mode);
    }
}
