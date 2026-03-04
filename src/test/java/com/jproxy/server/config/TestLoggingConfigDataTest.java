package com.jproxy.server.app;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertTrue;

class TestLoggingConfigDataTest {
    @Test
    void suppressesExpectedLittleProxyHandshakeErrorsInTests() throws Exception {
        Path config = Path.of("src/test/resources/logback-test.xml");
        assertTrue(Files.exists(config));

        String text = Files.readString(config, StandardCharsets.UTF_8);
        assertTrue(text.contains("org.littleshoot.proxy.impl.ProxyToServerConnection"));
        assertTrue(text.contains("level=\"OFF\""));
        assertTrue(text.contains("io.netty.channel.AbstractChannelHandlerContext"));
        assertTrue(text.contains("name=\"io.netty.channel\""));
    }

    @Test
    void productionLogbackConfigWritesApplicationLogsToFile() throws Exception {
        Path config = Path.of("src/main/resources/logback.xml");
        assertTrue(Files.exists(config));

        String text = Files.readString(config, StandardCharsets.UTF_8);
        assertTrue(text.contains("name=\"LOG_DIR\""));
        assertTrue(text.contains("RollingFileAppender"));
        assertTrue(text.contains("${LOG_DIR}/monitor.log"));
        assertTrue(text.contains("appender-ref ref=\"APP_FILE\""));
    }
}
