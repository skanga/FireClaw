package com.jproxy.server.threat;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.core.json.JsonWriteFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.jproxy.server.util.StringUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.util.Objects;

public record ThreatData(
        String direction,
        String protocol,
        String threatType,
        String pattern,
        String snippet,
        String source,
        String dest,
        Instant timestamp
) {
    private static final int MAX_SNIPPET_LEN = 200;
    private static final Logger LOGGER = LoggerFactory.getLogger(ThreatData.class);
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper()
            .enable(JsonWriteFeature.ESCAPE_NON_ASCII.mappedFeature());

    public ThreatData {
        direction = normalize(direction);
        protocol = normalize(protocol);
        threatType = normalize(threatType);
        pattern = normalize(pattern);
        source = source == null ? "" : source;
        dest = dest == null ? "" : dest;
        snippet = snippet == null ? "" : snippet;
        if (snippet.length() > MAX_SNIPPET_LEN) {
            snippet = snippet.substring(0, MAX_SNIPPET_LEN);
        }
        if (timestamp == null) {
            timestamp = Instant.now();
        }
    }

    public String dedupKey() {
        return pattern + ":" + dest + ":" + direction;
    }

    public String toJsonLine() {
        return toJsonLine(OBJECT_MAPPER);
    }

    String toJsonLine(ObjectMapper mapper) {
        try {
            return mapper.writeValueAsString(new ThreatDataJson(
                    direction,
                    protocol,
                    threatType,
                    pattern,
                    snippet,
                    source,
                    dest,
                    timestamp.toString()
            ));
        } catch (Exception e) {
            LOGGER.warn("Failed to serialize threat event, using manual JSON fallback: {}", e.toString());
            LOGGER.debug("Threat event serialization failure detail", e);
            return fallbackJsonLine();
        }
    }

    private static String normalize(String value) {
        return Objects.requireNonNullElse(value, "");
    }

    private String fallbackJsonLine() {
        return "{"
                + "\"direction\":\"" + StringUtils.jsonEscape(direction) + "\","
                + "\"protocol\":\"" + StringUtils.jsonEscape(protocol) + "\","
                + "\"threat_type\":\"" + StringUtils.jsonEscape(threatType) + "\","
                + "\"pattern\":\"" + StringUtils.jsonEscape(pattern) + "\","
                + "\"snippet\":\"" + StringUtils.jsonEscape(snippet) + "\","
                + "\"source\":\"" + StringUtils.jsonEscape(source) + "\","
                + "\"dest\":\"" + StringUtils.jsonEscape(dest) + "\","
                + "\"timestamp\":\"" + StringUtils.jsonEscape(timestamp.toString()) + "\""
                + "}";
    }

    private record ThreatDataJson(
            String direction,
            String protocol,
            @JsonProperty("threat_type") String threatType,
            String pattern,
            String snippet,
            String source,
            String dest,
            String timestamp
    ) {
    }
}
