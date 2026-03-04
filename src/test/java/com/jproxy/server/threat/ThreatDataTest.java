package com.jproxy.server.threat;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ThreatDataTest {
    @Test
    void serializesControlCharsAndSupplementaryCodePointsSafely() {
        ThreatData threatData = new ThreatData(
                "outbound",
                "https",
                "EXFIL",
                "dotenv_file",
                "a\b\f\n\r\t emoji=\uD83D\uDE00",
                "src",
                "dst",
                Instant.parse("2026-01-01T00:00:00Z")
        );

        String json = threatData.toJsonLine();

        assertFalse(json.contains("\b"), "JSON must not contain raw backspace control characters");
        assertFalse(json.contains("\f"), "JSON must not contain raw form-feed control characters");
        assertTrue(
                json.contains("\\b") || json.contains("\\u0008"),
                "backspace should be escaped"
        );
        assertTrue(
                json.contains("\\f") || json.contains("\\u000c"),
                "form feed should be escaped"
        );
        assertTrue(
                json.matches(".*\\\\u[dD]83[dD]\\\\u[dD][eE]00.*"),
                "supplementary code points should be surrogate-escaped"
        );
    }

    @Test
    void fallsBackToManualJsonWhenJacksonSerializationFails() {
        ThreatData threatData = new ThreatData(
                "outbound",
                "https",
                "EXFIL",
                "dotenv_file",
                "snippet",
                "src",
                "dst",
                Instant.parse("2026-01-01T00:00:00Z")
        );
        ObjectMapper failingMapper = new ObjectMapper() {
            @Override
            public String writeValueAsString(Object value) throws JsonProcessingException {
                throw new JsonProcessingException("intentional test failure") {
                };
            }
        };

        String json = assertDoesNotThrow(() -> threatData.toJsonLine(failingMapper));
        assertTrue(json.contains("\"threat_type\":\"EXFIL\""));
        assertTrue(json.contains("\"pattern\":\"dotenv_file\""));
        assertTrue(json.contains("\"timestamp\":\"2026-01-01T00:00:00Z\""));
    }

    @Test
    void fallsBackToManualJsonWhenSerializerThrowsRuntimeException() {
        ThreatData threatData = new ThreatData(
                "outbound",
                "https",
                "EXFIL",
                "dotenv_file",
                "snippet",
                "src",
                "dst",
                Instant.parse("2026-01-01T00:00:00Z")
        );
        ObjectMapper failingMapper = new ObjectMapper() {
            @Override
            public String writeValueAsString(Object value) {
                throw new IllegalStateException("intentional runtime failure");
            }
        };

        String json = assertDoesNotThrow(() -> threatData.toJsonLine(failingMapper));
        assertTrue(json.contains("\"threat_type\":\"EXFIL\""));
        assertTrue(json.contains("\"pattern\":\"dotenv_file\""));
        assertTrue(json.contains("\"timestamp\":\"2026-01-01T00:00:00Z\""));
    }
}
