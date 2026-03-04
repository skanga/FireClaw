package com.jproxy.server.config;

import java.util.List;

public record RequestRewriteRule(
        String id,
        boolean enabled,
        RewriteWhen when,
        List<RewriteAction> actions
) {
    public RequestRewriteRule {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("rewrite rule id is required");
        }
        if (when == null) {
            when = new RewriteWhen(null, null, null, null, null);
        }
        if (actions == null || actions.isEmpty()) {
            throw new IllegalArgumentException("rewrite rule actions are required");
        }
        actions = List.copyOf(actions);
    }
}
