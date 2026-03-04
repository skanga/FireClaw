package com.jproxy.server.config;

import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

public record ConfigData(
        int port,
        int gatewayLocalPort,
        int gatewayTargetPort,
        boolean enableHttpProxy,
        boolean enableGatewayProxy,
        boolean allowRemoteClients,
        int maxConcurrentConnections,
        Path certDir,
        String caCommonName,
        String caAlias,
        String caPassword,
        String caOrganization,
        String caOrganizationalUnitName,
        String certOrganization,
        String certOrganizationalUnitName,
        Duration idleTimeout,
        Duration connectTimeout,
        String logLevel,
        Path logDir,
        int maxScanBytes,
        int scanOverlapBytes,
        Duration dedupWindow,
        long appLogMaxBytes,
        int appLogBackups,
        long threatLogMaxBytes,
        int threatLogBackups,
        boolean mitmEnabled,
        boolean insecureUpstreamTls,
        List<RequestRewriteRule> requestRewriteRules,
        boolean sshWatcherEnabled,
        Duration sshPollInterval
) {
    public static final int DEFAULT_PORT = 8888;
    public static final int DEFAULT_GATEWAY_LOCAL_PORT = 18_790;
    public static final int DEFAULT_GATEWAY_TARGET_PORT = 18_789;
    public static final boolean DEFAULT_ENABLE_HTTP_PROXY = true;
    public static final boolean DEFAULT_ENABLE_GATEWAY_PROXY = true;
    public static final boolean DEFAULT_ALLOW_REMOTE_CLIENTS = false;
    public static final int DEFAULT_MAX_CONCURRENT_CONNECTIONS = 200;
    public static final Path DEFAULT_CERT_DIR = Path.of("certs");
    public static final String DEFAULT_CA_COMMON_NAME = "JProxy CA";
    public static final String DEFAULT_CA_ALIAS = "jproxy-mitm";
    // Blank means "auto-manage via cert_dir secret file".
    public static final String DEFAULT_CA_PASSWORD = "";
    public static final String DEFAULT_CA_ORGANIZATION = "JProxy";
    public static final String DEFAULT_CA_ORG_UNIT = "MITM CA";
    public static final String DEFAULT_CERT_ORGANIZATION = "JProxy";
    public static final String DEFAULT_CERT_ORG_UNIT = "Intercepting Proxy CA";
    public static final Duration DEFAULT_IDLE_TIMEOUT = Duration.ofSeconds(30);
    public static final Duration DEFAULT_CONNECT_TIMEOUT = Duration.ofSeconds(10);
    public static final String DEFAULT_LOG_LEVEL = "info";
    public static final int DEFAULT_MAX_SCAN_BYTES = 65_536;
    public static final int DEFAULT_SCAN_OVERLAP_BYTES = 256;
    public static final Duration DEFAULT_DEDUP_WINDOW = Duration.ofSeconds(60);
    public static final long DEFAULT_APP_LOG_MAX_BYTES = 10L * 1024L * 1024L;
    public static final int DEFAULT_APP_LOG_BACKUPS = 3;
    public static final long DEFAULT_THREAT_LOG_MAX_BYTES = 10L * 1024L * 1024L;
    public static final int DEFAULT_THREAT_LOG_BACKUPS = 3;
    public static final boolean DEFAULT_MITM_ENABLED = true;
    public static final boolean DEFAULT_INSECURE_UPSTREAM_TLS = false;
    public static final List<RequestRewriteRule> DEFAULT_REQUEST_REWRITE_RULES = List.of();
    public static final boolean DEFAULT_SSH_WATCHER_ENABLED = true;
    public static final Duration DEFAULT_SSH_POLL_INTERVAL = Duration.ofSeconds(10);

    public ConfigData {
        port = validatePort("http_proxy_port", port);
        gatewayLocalPort = validatePort("gateway_local_port", gatewayLocalPort);
        gatewayTargetPort = validatePort("gateway_target_port", gatewayTargetPort);
        // Enforce sane lower bounds at the configuration boundary so downstream
        // services can assume validated values.
        maxConcurrentConnections = Math.max(1, maxConcurrentConnections);
        maxScanBytes = Math.max(0, maxScanBytes);
        scanOverlapBytes = Math.max(0, Math.min(scanOverlapBytes, maxScanBytes));
        appLogMaxBytes = Math.max(1L, appLogMaxBytes);
        appLogBackups = Math.max(1, appLogBackups);
        threatLogMaxBytes = Math.max(1L, threatLogMaxBytes);
        threatLogBackups = Math.max(1, threatLogBackups);
        requestRewriteRules = requestRewriteRules == null ? List.of() : List.copyOf(requestRewriteRules);
        caAlias = defaultIfBlank(caAlias, DEFAULT_CA_ALIAS);
        caPassword = defaultIfBlank(caPassword, DEFAULT_CA_PASSWORD);
        caOrganization = defaultIfBlank(caOrganization, DEFAULT_CA_ORGANIZATION);
        caOrganizationalUnitName = defaultIfBlank(caOrganizationalUnitName, DEFAULT_CA_ORG_UNIT);
        certOrganization = defaultIfBlank(certOrganization, DEFAULT_CERT_ORGANIZATION);
        certOrganizationalUnitName = defaultIfBlank(certOrganizationalUnitName, DEFAULT_CERT_ORG_UNIT);
    }

    public ConfigData(
            int port,
            Path certDir,
            String caCommonName,
            Duration idleTimeout,
            Duration connectTimeout,
            String logLevel
    ) {
        this(
                port,
                DEFAULT_GATEWAY_LOCAL_PORT,
                DEFAULT_GATEWAY_TARGET_PORT,
                DEFAULT_ENABLE_HTTP_PROXY,
                DEFAULT_ENABLE_GATEWAY_PROXY,
                DEFAULT_ALLOW_REMOTE_CLIENTS,
                DEFAULT_MAX_CONCURRENT_CONNECTIONS,
                certDir,
                caCommonName,
                DEFAULT_CA_ALIAS,
                DEFAULT_CA_PASSWORD,
                DEFAULT_CA_ORGANIZATION,
                DEFAULT_CA_ORG_UNIT,
                DEFAULT_CERT_ORGANIZATION,
                DEFAULT_CERT_ORG_UNIT,
                idleTimeout,
                connectTimeout,
                logLevel,
                defaultLogDir(),
                DEFAULT_MAX_SCAN_BYTES,
                DEFAULT_SCAN_OVERLAP_BYTES,
                DEFAULT_DEDUP_WINDOW,
                DEFAULT_APP_LOG_MAX_BYTES,
                DEFAULT_APP_LOG_BACKUPS,
                DEFAULT_THREAT_LOG_MAX_BYTES,
                DEFAULT_THREAT_LOG_BACKUPS,
                DEFAULT_MITM_ENABLED,
                DEFAULT_INSECURE_UPSTREAM_TLS,
                DEFAULT_REQUEST_REWRITE_RULES,
                DEFAULT_SSH_WATCHER_ENABLED,
                DEFAULT_SSH_POLL_INTERVAL
        );
    }

    public static ConfigData defaults() {
        return builder().build();
    }

    public ConfigData withMitmEnabled(boolean enabled) {
        return toBuilder().mitmEnabled(enabled).build();
    }

    public ConfigData withInsecureUpstreamTls(boolean enabled) {
        return toBuilder().insecureUpstreamTls(enabled).build();
    }

    public static Builder builder() {
        return new Builder();
    }

    public Builder toBuilder() {
        return new Builder(this);
    }

    public static final class Builder {
        private int port = DEFAULT_PORT;
        private int gatewayLocalPort = DEFAULT_GATEWAY_LOCAL_PORT;
        private int gatewayTargetPort = DEFAULT_GATEWAY_TARGET_PORT;
        private boolean enableHttpProxy = DEFAULT_ENABLE_HTTP_PROXY;
        private boolean enableGatewayProxy = DEFAULT_ENABLE_GATEWAY_PROXY;
        private boolean allowRemoteClients = DEFAULT_ALLOW_REMOTE_CLIENTS;
        private int maxConcurrentConnections = DEFAULT_MAX_CONCURRENT_CONNECTIONS;
        private Path certDir = DEFAULT_CERT_DIR;
        private String caCommonName = DEFAULT_CA_COMMON_NAME;
        private String caAlias = DEFAULT_CA_ALIAS;
        private String caPassword = DEFAULT_CA_PASSWORD;
        private String caOrganization = DEFAULT_CA_ORGANIZATION;
        private String caOrganizationalUnitName = DEFAULT_CA_ORG_UNIT;
        private String certOrganization = DEFAULT_CERT_ORGANIZATION;
        private String certOrganizationalUnitName = DEFAULT_CERT_ORG_UNIT;
        private Duration idleTimeout = DEFAULT_IDLE_TIMEOUT;
        private Duration connectTimeout = DEFAULT_CONNECT_TIMEOUT;
        private String logLevel = DEFAULT_LOG_LEVEL;
        private Path logDir = defaultLogDir();
        private int maxScanBytes = DEFAULT_MAX_SCAN_BYTES;
        private int scanOverlapBytes = DEFAULT_SCAN_OVERLAP_BYTES;
        private Duration dedupWindow = DEFAULT_DEDUP_WINDOW;
        private long appLogMaxBytes = DEFAULT_APP_LOG_MAX_BYTES;
        private int appLogBackups = DEFAULT_APP_LOG_BACKUPS;
        private long threatLogMaxBytes = DEFAULT_THREAT_LOG_MAX_BYTES;
        private int threatLogBackups = DEFAULT_THREAT_LOG_BACKUPS;
        private boolean mitmEnabled = DEFAULT_MITM_ENABLED;
        private boolean insecureUpstreamTls = DEFAULT_INSECURE_UPSTREAM_TLS;
        private List<RequestRewriteRule> requestRewriteRules = DEFAULT_REQUEST_REWRITE_RULES;
        private boolean sshWatcherEnabled = DEFAULT_SSH_WATCHER_ENABLED;
        private Duration sshPollInterval = DEFAULT_SSH_POLL_INTERVAL;

        private Builder() {
        }

        private Builder(ConfigData source) {
            this.port = source.port();
            this.gatewayLocalPort = source.gatewayLocalPort();
            this.gatewayTargetPort = source.gatewayTargetPort();
            this.enableHttpProxy = source.enableHttpProxy();
            this.enableGatewayProxy = source.enableGatewayProxy();
            this.allowRemoteClients = source.allowRemoteClients();
            this.maxConcurrentConnections = source.maxConcurrentConnections();
            this.certDir = source.certDir();
            this.caCommonName = source.caCommonName();
            this.caAlias = source.caAlias();
            this.caPassword = source.caPassword();
            this.caOrganization = source.caOrganization();
            this.caOrganizationalUnitName = source.caOrganizationalUnitName();
            this.certOrganization = source.certOrganization();
            this.certOrganizationalUnitName = source.certOrganizationalUnitName();
            this.idleTimeout = source.idleTimeout();
            this.connectTimeout = source.connectTimeout();
            this.logLevel = source.logLevel();
            this.logDir = source.logDir();
            this.maxScanBytes = source.maxScanBytes();
            this.scanOverlapBytes = source.scanOverlapBytes();
            this.dedupWindow = source.dedupWindow();
            this.appLogMaxBytes = source.appLogMaxBytes();
            this.appLogBackups = source.appLogBackups();
            this.threatLogMaxBytes = source.threatLogMaxBytes();
            this.threatLogBackups = source.threatLogBackups();
            this.mitmEnabled = source.mitmEnabled();
            this.insecureUpstreamTls = source.insecureUpstreamTls();
            this.requestRewriteRules = source.requestRewriteRules();
            this.sshWatcherEnabled = source.sshWatcherEnabled();
            this.sshPollInterval = source.sshPollInterval();
        }

        public Builder port(int port) {
            this.port = port;
            return this;
        }

        public Builder gatewayLocalPort(int gatewayLocalPort) {
            this.gatewayLocalPort = gatewayLocalPort;
            return this;
        }

        public Builder gatewayTargetPort(int gatewayTargetPort) {
            this.gatewayTargetPort = gatewayTargetPort;
            return this;
        }

        public Builder enableHttpProxy(boolean enableHttpProxy) {
            this.enableHttpProxy = enableHttpProxy;
            return this;
        }

        public Builder enableGatewayProxy(boolean enableGatewayProxy) {
            this.enableGatewayProxy = enableGatewayProxy;
            return this;
        }

        public Builder allowRemoteClients(boolean allowRemoteClients) {
            this.allowRemoteClients = allowRemoteClients;
            return this;
        }

        public Builder maxConcurrentConnections(int maxConcurrentConnections) {
            this.maxConcurrentConnections = maxConcurrentConnections;
            return this;
        }

        public Builder certDir(Path certDir) {
            this.certDir = certDir;
            return this;
        }

        public Builder caCommonName(String caCommonName) {
            this.caCommonName = caCommonName;
            return this;
        }

        public Builder caAlias(String caAlias) {
            this.caAlias = caAlias;
            return this;
        }

        public Builder caPassword(String caPassword) {
            this.caPassword = caPassword;
            return this;
        }

        public Builder caOrganization(String caOrganization) {
            this.caOrganization = caOrganization;
            return this;
        }

        public Builder caOrganizationalUnitName(String caOrganizationalUnitName) {
            this.caOrganizationalUnitName = caOrganizationalUnitName;
            return this;
        }

        public Builder certOrganization(String certOrganization) {
            this.certOrganization = certOrganization;
            return this;
        }

        public Builder certOrganizationalUnitName(String certOrganizationalUnitName) {
            this.certOrganizationalUnitName = certOrganizationalUnitName;
            return this;
        }

        public Builder idleTimeout(Duration idleTimeout) {
            this.idleTimeout = idleTimeout;
            return this;
        }

        public Builder connectTimeout(Duration connectTimeout) {
            this.connectTimeout = connectTimeout;
            return this;
        }

        public Builder logLevel(String logLevel) {
            this.logLevel = logLevel;
            return this;
        }

        public Builder logDir(Path logDir) {
            this.logDir = logDir;
            return this;
        }

        public Builder maxScanBytes(int maxScanBytes) {
            this.maxScanBytes = maxScanBytes;
            return this;
        }

        public Builder scanOverlapBytes(int scanOverlapBytes) {
            this.scanOverlapBytes = scanOverlapBytes;
            return this;
        }

        public Builder dedupWindow(Duration dedupWindow) {
            this.dedupWindow = dedupWindow;
            return this;
        }

        public Builder appLogMaxBytes(long appLogMaxBytes) {
            this.appLogMaxBytes = appLogMaxBytes;
            return this;
        }

        public Builder appLogBackups(int appLogBackups) {
            this.appLogBackups = appLogBackups;
            return this;
        }

        public Builder threatLogMaxBytes(long threatLogMaxBytes) {
            this.threatLogMaxBytes = threatLogMaxBytes;
            return this;
        }

        public Builder threatLogBackups(int threatLogBackups) {
            this.threatLogBackups = threatLogBackups;
            return this;
        }

        public Builder mitmEnabled(boolean mitmEnabled) {
            this.mitmEnabled = mitmEnabled;
            return this;
        }

        public Builder insecureUpstreamTls(boolean insecureUpstreamTls) {
            this.insecureUpstreamTls = insecureUpstreamTls;
            return this;
        }

        public Builder requestRewriteRules(List<RequestRewriteRule> requestRewriteRules) {
            this.requestRewriteRules = requestRewriteRules == null ? List.of() : List.copyOf(requestRewriteRules);
            return this;
        }

        public Builder sshWatcherEnabled(boolean sshWatcherEnabled) {
            this.sshWatcherEnabled = sshWatcherEnabled;
            return this;
        }

        public Builder sshPollInterval(Duration sshPollInterval) {
            this.sshPollInterval = sshPollInterval;
            return this;
        }

        public ConfigData build() {
            return new ConfigData(
                    port,
                    gatewayLocalPort,
                    gatewayTargetPort,
                    enableHttpProxy,
                    enableGatewayProxy,
                    allowRemoteClients,
                    maxConcurrentConnections,
                    certDir,
                    caCommonName,
                    caAlias,
                    caPassword,
                    caOrganization,
                    caOrganizationalUnitName,
                    certOrganization,
                    certOrganizationalUnitName,
                    idleTimeout,
                    connectTimeout,
                    logLevel,
                    logDir,
                    maxScanBytes,
                    scanOverlapBytes,
                    dedupWindow,
                    appLogMaxBytes,
                    appLogBackups,
                    threatLogMaxBytes,
                    threatLogBackups,
                    mitmEnabled,
                    insecureUpstreamTls,
                    requestRewriteRules,
                    sshWatcherEnabled,
                    sshPollInterval
            );
        }
    }

    public static Path defaultLogDir() {
        return Path.of(System.getProperty("java.io.tmpdir"), "jproxy");
    }

    private static String defaultIfBlank(String value, String fallback) {
        if (value == null || value.isBlank()) {
            return fallback;
        }
        return value;
    }

    private static int validatePort(String key, int port) {
        if (port < 0 || port > 65_535) {
            throw new IllegalArgumentException(
                    "Invalid " + key + ": " + port + " (expected 0-65535)"
            );
        }
        return port;
    }
}
