package com.jproxy.server.config;

public record RewriteAction(
        RewriteActionType type,
        String name,
        String value,
        RewriteMode mode
) {
    public RewriteAction {
        if (type == null) {
            throw new IllegalArgumentException("rewrite action type is required");
        }
        if (name == null || name.isBlank()) {
            throw new IllegalArgumentException("rewrite action name is required");
        }
        if (value == null) {
            value = "";
        }
        if (mode == null) {
            mode = RewriteMode.SET_IF_ABSENT;
        }
    }
}
