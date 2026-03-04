package com.jproxy.server.services;

import java.util.List;

public record RewriteResult(
        List<String> appliedRuleIds,
        int actionsApplied,
        int warnings
) {
    public RewriteResult {
        appliedRuleIds = appliedRuleIds == null ? List.of() : List.copyOf(appliedRuleIds);
        actionsApplied = Math.max(0, actionsApplied);
        warnings = Math.max(0, warnings);
    }

    public static RewriteResult empty() {
        return new RewriteResult(List.of(), 0, 0);
    }
}
