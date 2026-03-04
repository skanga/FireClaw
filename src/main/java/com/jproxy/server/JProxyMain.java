package com.jproxy.server;

import com.jproxy.server.app.MonitorRuntime;
import com.jproxy.server.app.PidFileManager;
import com.jproxy.server.config.ConfigData;
import com.jproxy.server.config.ConfigLoader;
import com.jproxy.server.threat.ThreatStore;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.atomic.AtomicBoolean;

@Command(
        name = "jproxy",
        mixinStandardHelpOptions = true,
        subcommands = {
                JProxyMain.StartCommand.class,
                JProxyMain.StopCommand.class,
                JProxyMain.StatusCommand.class,
                JProxyMain.ThreatsCommand.class
        },
        description = "JProxy monitor commands"
)
public final class JProxyMain implements Runnable {
    private static final Logger LOGGER = LoggerFactory.getLogger(JProxyMain.class);

    public static void main(String[] args) {
        int exitCode = new CommandLine(new JProxyMain()).execute(args);
        if (exitCode != 0) {
            System.exit(exitCode);
        }
    }

    @Override
    public void run() {
        CommandLine.usage(this, System.out);
    }

    private abstract static class BaseConfigCommand implements Callable<Integer> {
        @Option(names = "--config", description = "JSON config file path")
        Path configPath;

        protected ConfigData loadConfig() throws Exception {
            return ConfigLoader.load(configPath);
        }
    }

    @Command(name = "start", description = "Start proxy monitor in foreground")
    public static final class StartCommand extends BaseConfigCommand {
        @Option(names = "--no-mitm", description = "Disable MITM HTTPS interception")
        boolean noMitm;

        @Option(names = "--insecure-upstream-tls", description = "Skip upstream TLS certificate validation in MITM mode")
        boolean insecureUpstreamTls;

        @Override
        public Integer call() throws Exception {
            ConfigData configData = loadConfig();
            if (noMitm) {
                configData = configData.withMitmEnabled(false);
            }
            if (insecureUpstreamTls) {
                configData = configData.withInsecureUpstreamTls(true);
            }
            configureLogging(configData);

            PidFileManager pidManager = new PidFileManager(configData.logDir().resolve("monitor.pid"));
            if (pidManager.isRunning()) {
                Optional<Long> pid = pidManager.readPid();
                System.err.println("Already running (PID " + pid.map(String::valueOf).orElse("?") + ").");
                return 1;
            }

            pidManager.writeCurrentPid();
            MonitorRuntime runtime = new MonitorRuntime(configData);
            AtomicBoolean closed = new AtomicBoolean(false);

            Runnable shutdown = () -> {
                if (!closed.compareAndSet(false, true)) {
                    return;
                }
                // Always clear runtime resources and PID marker together so stale PID
                // files do not survive abnormal exits.
                runtime.close();
                pidManager.clear();
            };

            Thread hookThread = new Thread(shutdown, "jproxy-shutdown");
            Runtime.getRuntime().addShutdownHook(hookThread);
            try {
                runtime.start();
                LOGGER.info("Monitor runtime started (logDir={})", configData.logDir().toAbsolutePath());
                runtime.join();
                return 0;
            } finally {
                removeShutdownHookQuietly(hookThread);
                shutdown.run();
            }
        }
    }

    @Command(name = "stop", description = "Stop running monitor")
    public static final class StopCommand extends BaseConfigCommand {
        @Override
        public Integer call() throws Exception {
            ConfigData configData = loadConfig();
            PidFileManager pidManager = new PidFileManager(configData.logDir().resolve("monitor.pid"));
            if (!pidManager.isRunning()) {
                System.out.println("Not running.");
                pidManager.clear();
                return 0;
            }
            boolean stopped = pidManager.stopExistingProcess(Duration.ofSeconds(5));
            System.out.println(stopped ? "Stopped." : "Failed to stop process.");
            return stopped ? 0 : 1;
        }
    }

    @Command(name = "status", description = "Show monitor status and recent threats")
    public static final class StatusCommand extends BaseConfigCommand {
        @Override
        public Integer call() throws Exception {
            ConfigData configData = loadConfig();
            PidFileManager pidManager = new PidFileManager(configData.logDir().resolve("monitor.pid"));
            Optional<Long> pid = pidManager.readPid();
            boolean running = pidManager.isRunning();
            if (running) {
                System.out.println("JProxy: RUNNING (PID " + pid.orElse(-1L) + ")");
            } else {
                if (pid.isPresent()) {
                    pidManager.clear();
                }
                System.out.println("JProxy: STOPPED");
            }
            ThreatStore threatStore = new ThreatStore(
                    configData.logDir().resolve("threats.jsonl"),
                    configData.threatLogBackups()
            );
            List<String> recent = threatStore.readRecent(5);
            System.out.println(threatStore.asJsonArray(recent));
            return 0;
        }
    }

    @Command(name = "threats", description = "Print recent threats as JSON")
    public static final class ThreatsCommand extends BaseConfigCommand {
        @Option(names = "--limit", defaultValue = "10", description = "Maximum number of threats to return")
        int limit;

        @Override
        public Integer call() throws Exception {
            ConfigData configData = loadConfig();
            ThreatStore threatStore = new ThreatStore(
                    configData.logDir().resolve("threats.jsonl"),
                    configData.threatLogBackups()
            );
            List<String> recent = threatStore.readRecent(limit);
            System.out.println(threatStore.asJsonArray(recent));
            return 0;
        }
    }

    private static void configureLogging(ConfigData configData) throws Exception {
        if (configData.logLevel() != null) {
            System.setProperty("log.level", configData.logLevel().toUpperCase(Locale.ROOT));
        }
        Path logDir = configData.logDir().toAbsolutePath();
        Files.createDirectories(logDir);
        System.setProperty("log.dir", logDir.toString());
        System.setProperty("app.log.max_bytes", String.valueOf(configData.appLogMaxBytes()));
        System.setProperty("app.log.backups", String.valueOf(configData.appLogBackups()));
    }

    static boolean removeShutdownHookQuietly(Thread hookThread) {
        if (hookThread == null) {
            return false;
        }
        try {
            return Runtime.getRuntime().removeShutdownHook(hookThread);
        } catch (IllegalStateException ignored) {
            // JVM shutdown already in progress; hook execution is handled by the runtime.
            return false;
        }
    }
}
