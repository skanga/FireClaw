package com.jproxy.server.services;

import com.jproxy.server.config.RequestRewriteRule;
import com.jproxy.server.config.RewriteAction;
import com.jproxy.server.config.RewriteActionType;
import com.jproxy.server.config.RewriteMode;
import com.jproxy.server.config.RewriteStage;
import com.jproxy.server.config.RewriteWhen;
import io.netty.handler.codec.http.DefaultHttpRequest;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpVersion;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RequestRewriterTest {
    @Test
    void returnsEmptyResultWhenRequestOrStageMissing() {
        RequestRewriter rewriter = new RequestRewriter(List.of());

        RewriteResult nullRequest = rewriter.apply(null, RewriteStage.REQUEST, null);
        RewriteResult nullStage = rewriter.apply(
                new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/"),
                null,
                null
        );

        assertTrue(nullRequest.appliedRuleIds().isEmpty());
        assertEquals(0, nullRequest.actionsApplied());
        assertEquals(0, nullRequest.warnings());
        assertTrue(nullStage.appliedRuleIds().isEmpty());
        assertEquals(0, nullStage.actionsApplied());
        assertEquals(0, nullStage.warnings());
    }

    @Test
    void nullStagesInWhenMatchesAllStagesWithoutNpe() {
        RequestRewriter rewriter = new RequestRewriter(List.of(new RequestRewriteRule(
                "null-stages",
                true,
                new RewriteWhen(null, null, null, null, Map.of()),
                List.of(new RewriteAction(RewriteActionType.HEADER, "X-Stage", "matched", RewriteMode.OVERWRITE))
        )));

        DefaultHttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/items");
        request.headers().set("Host", "example.test");
        RewriteResult requestResult = rewriter.apply(request, RewriteStage.REQUEST, null);

        DefaultHttpRequest connect = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.CONNECT, "example.test:443");
        RewriteResult connectResult = rewriter.apply(connect, RewriteStage.CONNECT, null);

        assertEquals("matched", request.headers().get("X-Stage"));
        assertEquals("matched", connect.headers().get("X-Stage"));
        assertEquals(1, requestResult.actionsApplied());
        assertEquals(1, connectResult.actionsApplied());
    }

    @Test
    void appendsHeaderAndQueryParamForMatchingRequestRule() {
        RequestRewriter rewriter = new RequestRewriter(List.of(new RequestRewriteRule(
                "r1",
                true,
                new RewriteWhen(Set.of(RewriteStage.REQUEST), Set.of("GET"), "example\\.test", "^/items", Map.of()),
                List.of(
                        new RewriteAction(RewriteActionType.HEADER, "X-Test", "v1", RewriteMode.OVERWRITE),
                        new RewriteAction(RewriteActionType.QUERY_PARAM, "trace", "abc", RewriteMode.APPEND)
                )
        )));

        DefaultHttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET,
                "http://example.test/items?id=1");
        request.headers().set("Host", "example.test");

        RewriteResult result = rewriter.apply(request, RewriteStage.REQUEST, null);

        assertEquals("v1", request.headers().get("X-Test"));
        assertTrue(request.uri().contains("id=1"), request::uri);
        assertTrue(request.uri().contains("trace=abc"), request::uri);
        assertEquals(2, result.actionsApplied());
        assertEquals(1, result.appliedRuleIds().size());
    }

    @Test
    void supportsSetIfAbsentAndOverwriteModes() {
        RequestRewriter rewriter = new RequestRewriter(List.of(new RequestRewriteRule(
                "r2",
                true,
                new RewriteWhen(Set.of(RewriteStage.REQUEST), Set.of("GET"), null, null, Map.of()),
                List.of(
                        new RewriteAction(RewriteActionType.HEADER, "X-Token", "first", RewriteMode.SET_IF_ABSENT),
                        new RewriteAction(RewriteActionType.HEADER, "X-Token", "second", RewriteMode.OVERWRITE)
                )
        )));

        DefaultHttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/path");
        request.headers().set("Host", "example.test");

        rewriter.apply(request, RewriteStage.REQUEST, null);

        assertEquals("second", request.headers().get("X-Token"));
    }

    @Test
    void setIfAbsentQueryActionDoesNotDuplicateExistingDecodedKey() {
        RequestRewriter rewriter = new RequestRewriter(List.of(new RequestRewriteRule(
                "set-if-absent-query",
                true,
                new RewriteWhen(Set.of(RewriteStage.REQUEST), Set.of("GET"), null, null, Map.of()),
                List.of(new RewriteAction(RewriteActionType.QUERY_PARAM, "trace id", "new", RewriteMode.SET_IF_ABSENT))
        )));

        DefaultHttpRequest request = new DefaultHttpRequest(
                HttpVersion.HTTP_1_1,
                HttpMethod.GET,
                "/path?trace%20id=old"
        );
        request.headers().set("Host", "example.test");

        RewriteResult result = rewriter.apply(request, RewriteStage.REQUEST, null);

        assertEquals("/path?trace%20id=old", request.uri());
        assertEquals(1, result.actionsApplied());
    }

    @Test
    void treatsQueryActionsAsNotApplicableOnConnect() {
        RequestRewriter rewriter = new RequestRewriter(List.of(new RequestRewriteRule(
                "r3",
                true,
                new RewriteWhen(Set.of(RewriteStage.CONNECT), Set.of("CONNECT"), null, null, Map.of()),
                List.of(new RewriteAction(RewriteActionType.QUERY_PARAM, "trace", "abc", RewriteMode.APPEND))
        )));

        DefaultHttpRequest connect = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.CONNECT, "example.test:443");
        RewriteResult result = rewriter.apply(connect, RewriteStage.CONNECT, null);

        assertEquals("example.test:443", connect.uri());
        assertEquals(0, result.actionsApplied());
        assertTrue(result.warnings() > 0);
        assertFalse(result.appliedRuleIds().isEmpty());
    }

    @Test
    void failsOpenWhenQueryRewriteCannotParseUri() {
        RequestRewriter rewriter = new RequestRewriter(List.of(new RequestRewriteRule(
                "r4",
                true,
                new RewriteWhen(Set.of(RewriteStage.REQUEST), Set.of("GET"), null, null, Map.of()),
                List.of(new RewriteAction(RewriteActionType.QUERY_PARAM, "trace", "abc", RewriteMode.APPEND))
        )));

        DefaultHttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "http://[::1");
        String originalUri = request.uri();

        RewriteResult result = rewriter.apply(request, RewriteStage.REQUEST, null);

        assertEquals(originalUri, request.uri());
        assertEquals(0, result.actionsApplied());
        assertTrue(result.warnings() > 0);
    }

    @Test
    void invalidRegexDoesNotBroadenRuleScope() {
        RequestRewriter rewriter = new RequestRewriter(List.of(new RequestRewriteRule(
                "invalid-regex",
                true,
                new RewriteWhen(Set.of(RewriteStage.REQUEST), Set.of("GET"), "[", "^/items", Map.of()),
                List.of(new RewriteAction(RewriteActionType.HEADER, "X-Test", "v1", RewriteMode.OVERWRITE))
        )));

        DefaultHttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET,
                "http://example.test/items");
        request.headers().set("Host", "example.test");

        RewriteResult result = rewriter.apply(request, RewriteStage.REQUEST, null);

        assertNull(request.headers().get("X-Test"));
        assertEquals(0, result.actionsApplied());
        assertTrue(result.appliedRuleIds().isEmpty());
    }

    @Test
    void blocksUnsafeHeaderRewriteActions() {
        RequestRewriter rewriter = new RequestRewriter(List.of(new RequestRewriteRule(
                "unsafe-header",
                true,
                new RewriteWhen(Set.of(RewriteStage.REQUEST), Set.of("GET"), null, null, Map.of()),
                List.of(new RewriteAction(RewriteActionType.HEADER, "Host", "attacker.example", RewriteMode.OVERWRITE))
        )));

        DefaultHttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/path");
        request.headers().set("Host", "example.test");

        RewriteResult result = rewriter.apply(request, RewriteStage.REQUEST, null);

        assertEquals("example.test", request.headers().get("Host"));
        assertEquals(0, result.actionsApplied());
        assertTrue(result.warnings() > 0);
    }

    @Test
    void doesNotApplyDisabledRule() {
        RequestRewriter rewriter = new RequestRewriter(List.of(new RequestRewriteRule(
                "disabled",
                false,
                new RewriteWhen(Set.of(RewriteStage.REQUEST), Set.of("GET"), null, null, Map.of()),
                List.of(new RewriteAction(RewriteActionType.HEADER, "X-Disabled", "1", RewriteMode.OVERWRITE))
        )));

        DefaultHttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/path");
        request.headers().set("Host", "example.test");

        RewriteResult result = rewriter.apply(request, RewriteStage.REQUEST, null);

        assertNull(request.headers().get("X-Disabled"));
        assertEquals(0, result.actionsApplied());
        assertTrue(result.appliedRuleIds().isEmpty());
    }

    @Test
    void matchesRelativeUriUsingHostHeaderWithPort() {
        RequestRewriter rewriter = new RequestRewriter(List.of(new RequestRewriteRule(
                "host-header-port",
                true,
                new RewriteWhen(Set.of(RewriteStage.REQUEST), Set.of("GET"), "^example\\.test$", null, Map.of()),
                List.of(new RewriteAction(RewriteActionType.HEADER, "X-Matched", "yes", RewriteMode.OVERWRITE))
        )));

        DefaultHttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/path");
        request.headers().set("Host", "example.test:8080");

        RewriteResult result = rewriter.apply(request, RewriteStage.REQUEST, null);

        assertEquals("yes", request.headers().get("X-Matched"));
        assertEquals(1, result.actionsApplied());
    }

    @Test
    void matchesIpv6HostHeaderWithoutPortForRequestStage() {
        RequestRewriter rewriter = new RequestRewriter(List.of(new RequestRewriteRule(
                "ipv6-request",
                true,
                new RewriteWhen(Set.of(RewriteStage.REQUEST), Set.of("GET"), "2001:db8::1", null, Map.of()),
                List.of(new RewriteAction(RewriteActionType.HEADER, "X-Ipv6", "yes", RewriteMode.OVERWRITE))
        )));

        DefaultHttpRequest request = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.GET, "/path");
        request.headers().set("Host", "[2001:db8::1]");

        RewriteResult result = rewriter.apply(request, RewriteStage.REQUEST, null);

        assertEquals("yes", request.headers().get("X-Ipv6"));
        assertEquals(1, result.actionsApplied());
        assertEquals(List.of("ipv6-request"), result.appliedRuleIds());
    }

    @Test
    void matchesBracketedIpv6ConnectAuthority() {
        RequestRewriter rewriter = new RequestRewriter(List.of(new RequestRewriteRule(
                "ipv6-connect",
                true,
                new RewriteWhen(Set.of(RewriteStage.CONNECT), Set.of("CONNECT"), "2001:db8::1", null, Map.of()),
                List.of(new RewriteAction(RewriteActionType.HEADER, "X-Ipv6", "yes", RewriteMode.OVERWRITE))
        )));

        DefaultHttpRequest connect = new DefaultHttpRequest(HttpVersion.HTTP_1_1, HttpMethod.CONNECT, "[2001:db8::1]:443");

        RewriteResult result = rewriter.apply(connect, RewriteStage.CONNECT, null);

        assertEquals("yes", connect.headers().get("X-Ipv6"));
        assertEquals(1, result.actionsApplied());
        assertEquals(List.of("ipv6-connect"), result.appliedRuleIds());
    }
}
