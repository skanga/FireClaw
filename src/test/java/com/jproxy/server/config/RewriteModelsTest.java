package com.jproxy.server.config;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RewriteModelsTest {
    @Test
    void rewriteActionRejectsMissingTypeOrName() {
        IllegalArgumentException missingType = assertThrows(
                IllegalArgumentException.class,
                () -> new RewriteAction(null, "X-Test", "v", RewriteMode.APPEND)
        );
        IllegalArgumentException missingName = assertThrows(
                IllegalArgumentException.class,
                () -> new RewriteAction(RewriteActionType.HEADER, "   ", "v", RewriteMode.APPEND)
        );

        assertTrue(missingType.getMessage().contains("type"));
        assertTrue(missingName.getMessage().contains("name"));
    }

    @Test
    void rewriteActionDefaultsNullValueAndMode() {
        RewriteAction action = new RewriteAction(RewriteActionType.QUERY_PARAM, "trace", null, null);

        assertEquals("", action.value());
        assertEquals(RewriteMode.SET_IF_ABSENT, action.mode());
    }

    @Test
    void rewriteWhenDefaultsAndNormalizesFields() {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("X-Trace", null);
        headers.put("", "ignored");
        headers.put("X-Mode", "strict");

        RewriteWhen when = new RewriteWhen(
                null,
                Set.of("get", "  ", "PoSt"),
                " ",
                "\t",
                headers
        );

        assertEquals(Set.of(RewriteStage.CONNECT, RewriteStage.REQUEST), when.stages());
        assertEquals(Set.of("GET", "POST"), when.methods());
        assertNull(when.hostRegex());
        assertNull(when.pathRegex());
        assertEquals("", when.headerEquals().get("X-Trace"));
        assertEquals("strict", when.headerEquals().get("X-Mode"));
        assertEquals(2, when.headerEquals().size());
    }

    @Test
    void rewriteWhenCopiesCollectionsAndExposesImmutableViews() {
        Set<RewriteStage> stages = new java.util.HashSet<>(Set.of(RewriteStage.REQUEST));
        Set<String> methods = new java.util.HashSet<>(Set.of("get"));
        Map<String, String> headers = new LinkedHashMap<>(Map.of("X-Test", "v1"));

        RewriteWhen when = new RewriteWhen(stages, methods, "example\\.test", "^/items", headers);

        stages.add(RewriteStage.CONNECT);
        methods.add("post");
        headers.put("X-Test-2", "v2");

        assertEquals(Set.of(RewriteStage.REQUEST), when.stages());
        assertEquals(Set.of("GET"), when.methods());
        assertEquals(Map.of("X-Test", "v1"), when.headerEquals());
        assertThrows(UnsupportedOperationException.class, () -> when.stages().add(RewriteStage.CONNECT));
        assertThrows(UnsupportedOperationException.class, () -> when.methods().add("POST"));
        assertThrows(UnsupportedOperationException.class, () -> when.headerEquals().put("X-New", "v"));
    }

    @Test
    void requestRewriteRuleRequiresIdAndActions() {
        IllegalArgumentException missingId = assertThrows(
                IllegalArgumentException.class,
                () -> new RequestRewriteRule(" ", true, null, List.of(new RewriteAction(
                        RewriteActionType.HEADER, "X-Test", "v", RewriteMode.APPEND
                )))
        );
        IllegalArgumentException missingActions = assertThrows(
                IllegalArgumentException.class,
                () -> new RequestRewriteRule("rule-1", true, null, List.of())
        );

        assertTrue(missingId.getMessage().contains("id"));
        assertTrue(missingActions.getMessage().contains("actions"));
    }

    @Test
    void requestRewriteRuleDefaultsWhenAndCopiesActions() {
        List<RewriteAction> actions = new ArrayList<>();
        actions.add(new RewriteAction(RewriteActionType.HEADER, "X-Test", "v1", RewriteMode.OVERWRITE));

        RequestRewriteRule rule = new RequestRewriteRule("rule-1", true, null, actions);
        actions.add(new RewriteAction(RewriteActionType.QUERY_PARAM, "trace", "t1", RewriteMode.APPEND));

        assertEquals(1, rule.actions().size());
        assertEquals(Set.of(RewriteStage.CONNECT, RewriteStage.REQUEST), rule.when().stages());
        assertThrows(UnsupportedOperationException.class, () -> rule.actions().add(
                new RewriteAction(RewriteActionType.HEADER, "X-Another", "v2", RewriteMode.APPEND)
        ));
    }
}
