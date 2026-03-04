package com.jproxy.server.config;

import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

public record RewriteWhen(
        Set<RewriteStage> stages,
        Set<String> methods,
        String hostRegex,
        String pathRegex,
        Map<String, String> headerEquals
) {
    public RewriteWhen {
        if (stages == null) {
            stages = Set.of(RewriteStage.values());
        } else {
            stages = Set.copyOf(stages);
        }
        if (methods == null || methods.isEmpty()) {
            methods = Set.of();
        } else {
            methods = methods.stream()
                    .filter(v -> v != null && !v.isBlank())
                    .map(v -> v.toUpperCase(Locale.ROOT))
                    .collect(Collectors.toUnmodifiableSet());
        }
        hostRegex = normalizeBlank(hostRegex);
        pathRegex = normalizeBlank(pathRegex);
        if (headerEquals == null || headerEquals.isEmpty()) {
            headerEquals = Map.of();
        } else {
            headerEquals = headerEquals.entrySet().stream()
                    .filter(entry -> entry.getKey() != null && !entry.getKey().isBlank())
                    .collect(Collectors.toUnmodifiableMap(
                            entry -> entry.getKey(),
                            entry -> entry.getValue() == null ? "" : entry.getValue(),
                            (a, b) -> b
                    ));
        }
    }

    private static String normalizeBlank(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return value;
    }
}
