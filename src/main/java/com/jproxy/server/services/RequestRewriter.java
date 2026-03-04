package com.jproxy.server.services;

import com.jproxy.server.config.RequestRewriteRule;
import com.jproxy.server.config.RewriteAction;
import com.jproxy.server.config.RewriteActionType;
import com.jproxy.server.config.RewriteMode;
import com.jproxy.server.config.RewriteStage;
import com.jproxy.server.util.HostUtils;
import io.netty.channel.ChannelHandlerContext;
import io.netty.handler.codec.http.HttpRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

public final class RequestRewriter {
    private static final Logger LOGGER = LoggerFactory.getLogger(RequestRewriter.class);
    private static final Set<String> UNSAFE_REWRITE_HEADERS = Set.of(
            "host",
            "content-length",
            "transfer-encoding",
            "connection",
            "proxy-connection",
            "keep-alive",
            "te",
            "trailer",
            "upgrade"
    );

    private final List<CompiledRule> rules;

    public RequestRewriter(List<RequestRewriteRule> rules) {
        if (rules == null || rules.isEmpty()) {
            this.rules = List.of();
            return;
        }
        List<CompiledRule> compiled = new ArrayList<>();
        for (RequestRewriteRule rule : rules) {
            if (rule == null) {
                continue;
            }
            compiled.add(CompiledRule.from(rule));
        }
        this.rules = List.copyOf(compiled);
    }

    public RewriteResult apply(HttpRequest request, RewriteStage stage, ChannelHandlerContext ctx) {
        if (request == null || stage == null || rules.isEmpty()) {
            return RewriteResult.empty();
        }

        String method = request.method() != null ? request.method().name() : "";
        String host = resolveHost(request, stage);
        String path = resolvePath(request, stage);
        List<String> appliedRuleIds = new ArrayList<>();
        int actionsApplied = 0;
        int warnings = 0;

        for (CompiledRule rule : rules) {
            if (!rule.rule.enabled()) {
                continue;
            }
            if (!rule.matches(stage, method, host, path, request)) {
                continue;
            }

            appliedRuleIds.add(rule.rule.id());
            for (RewriteAction action : rule.rule.actions()) {
                try {
                    int applied = applyAction(request, stage, action);
                    if (applied < 0) {
                        warnings++;
                    } else {
                        actionsApplied += applied;
                    }
                } catch (Exception e) {
                    warnings++;
                    LOGGER.warn("Rewrite action failed for rule '{}' (type={}, name={}): {}",
                            rule.rule.id(), action.type(), action.name(), e.getMessage());
                }
            }
        }

        return new RewriteResult(appliedRuleIds, actionsApplied, warnings);
    }

    private static int applyAction(HttpRequest request, RewriteStage stage, RewriteAction action) throws Exception {
        if (action.type() == RewriteActionType.HEADER) {
            return applyHeaderAction(request, action);
        }
        if (action.type() == RewriteActionType.QUERY_PARAM) {
            if (stage == RewriteStage.CONNECT) {
                LOGGER.warn("Query rewrite '{}' is not applicable to CONNECT request", action.name());
                return -1;
            }
            String rewritten = rewriteUriWithQueryAction(request.uri(), action);
            request.setUri(rewritten);
            return 1;
        }
        return 0;
    }

    private static int applyHeaderAction(HttpRequest request, RewriteAction action) {
        if (isUnsafeRewriteHeader(action.name())) {
            LOGGER.warn("Header rewrite '{}' is blocked for safety", action.name());
            return -1;
        }
        String existing = request.headers().get(action.name());
        return switch (action.mode()) {
            case SET_IF_ABSENT -> {
                if (existing == null) {
                    request.headers().set(action.name(), action.value());
                    yield 1;
                }
                yield 0;
            }
            case OVERWRITE -> {
                request.headers().set(action.name(), action.value());
                yield 1;
            }
            case APPEND -> {
                request.headers().add(action.name(), action.value());
                yield 1;
            }
        };
    }

    private static String rewriteUriWithQueryAction(String uri, RewriteAction action) throws Exception {
        URI parsed = URI.create(uri);
        String currentQuery = parsed.getRawQuery();
        List<QueryParam> params = parseQuery(currentQuery);
        boolean keyExists = containsKey(params, action.name());
        QueryParam newParam = new QueryParam(encodeQueryPart(action.name()), encodeQueryPart(action.value()));

        switch (action.mode()) {
            case SET_IF_ABSENT -> {
                if (!keyExists) {
                    params.add(newParam);
                }
            }
            case OVERWRITE -> {
                params.removeIf(param -> sameParamKey(param, action.name()));
                params.add(newParam);
            }
            case APPEND -> params.add(newParam);
        }

        String newQuery = params.isEmpty() ? null : toRawQuery(params);
        if (parsed.isAbsolute()) {
            return new URI(
                    parsed.getScheme(),
                    parsed.getRawAuthority(),
                    parsed.getRawPath(),
                    newQuery,
                    parsed.getRawFragment()
            ).toASCIIString();
        }

        String path = parsed.getRawPath();
        if (path == null || path.isEmpty()) {
            int queryIndex = uri.indexOf('?');
            int fragmentIndex = uri.indexOf('#');
            int end = queryIndex >= 0 ? queryIndex : fragmentIndex >= 0 ? fragmentIndex : uri.length();
            path = uri.substring(0, end);
            if (path.isEmpty()) {
                path = "/";
            }
        }
        String fragment = parsed.getRawFragment();
        StringBuilder rebuilt = new StringBuilder(path);
        if (newQuery != null && !newQuery.isEmpty()) {
            rebuilt.append('?').append(newQuery);
        }
        if (fragment != null && !fragment.isEmpty()) {
            rebuilt.append('#').append(fragment);
        }
        return rebuilt.toString();
    }

    private static List<QueryParam> parseQuery(String rawQuery) {
        if (rawQuery == null || rawQuery.isEmpty()) {
            return new ArrayList<>();
        }
        List<QueryParam> params = new ArrayList<>();
        String[] pairs = rawQuery.split("&", -1);
        for (String pair : pairs) {
            int separator = pair.indexOf('=');
            if (separator < 0) {
                params.add(new QueryParam(pair, null));
            } else {
                String name = pair.substring(0, separator);
                String value = pair.substring(separator + 1);
                params.add(new QueryParam(name, value));
            }
        }
        return params;
    }

    private static String toRawQuery(List<QueryParam> params) {
        StringBuilder builder = new StringBuilder();
        boolean first = true;
        for (QueryParam param : params) {
            if (!first) {
                builder.append('&');
            }
            builder.append(param.name());
            if (param.value() != null) {
                builder.append('=').append(param.value());
            }
            first = false;
        }
        return builder.toString();
    }

    private static boolean containsKey(List<QueryParam> params, String key) {
        for (QueryParam param : params) {
            if (sameParamKey(param, key)) {
                return true;
            }
        }
        return false;
    }

    private static boolean sameParamKey(QueryParam param, String key) {
        return decodeQueryPart(param.name()).equals(key);
    }

    private static String decodeQueryPart(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (Exception ignored) {
            return value;
        }
    }

    private static String encodeQueryPart(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static boolean isUnsafeRewriteHeader(String headerName) {
        return headerName != null && UNSAFE_REWRITE_HEADERS.contains(headerName.toLowerCase(Locale.ROOT));
    }

    private static String resolveHost(HttpRequest request, RewriteStage stage) {
        if (stage == RewriteStage.CONNECT) {
            return HostUtils.extractHostFromAuthority(request.uri());
        }
        try {
            URI parsed = URI.create(request.uri());
            if (parsed.getHost() != null && !parsed.getHost().isBlank()) {
                return parsed.getHost();
            }
        } catch (Exception ignored) {
            // Fall through to Host header.
        }
        String hostHeader = request.headers().get("Host");
        if (hostHeader == null) {
            return "";
        }
        return HostUtils.extractHostFromAuthority(hostHeader);
    }

    private static String resolvePath(HttpRequest request, RewriteStage stage) {
        if (stage == RewriteStage.CONNECT) {
            return "";
        }
        try {
            URI parsed = URI.create(request.uri());
            if (parsed.getRawPath() != null && !parsed.getRawPath().isEmpty()) {
                return parsed.getRawPath();
            }
        } catch (Exception ignored) {
            // Fall back to lightweight path parsing.
        }
        String uri = request.uri();
        int queryIndex = uri.indexOf('?');
        int fragmentIndex = uri.indexOf('#');
        int end = queryIndex >= 0 ? queryIndex : fragmentIndex >= 0 ? fragmentIndex : uri.length();
        return uri.substring(0, end);
    }

    private record QueryParam(String name, String value) {
    }

    private record CompiledRule(RequestRewriteRule rule, Pattern hostPattern, Pattern pathPattern, boolean valid) {
        private static CompiledRule from(RequestRewriteRule rule) {
            PatternCompileResult host = compilePattern(rule.when().hostRegex(), rule.id(), "host_regex");
            PatternCompileResult path = compilePattern(rule.when().pathRegex(), rule.id(), "path_regex");
            boolean valid = host.valid() && path.valid();
            if (!valid) {
                LOGGER.warn("Rewrite rule '{}' disabled due to invalid regex", rule.id());
            }
            return new CompiledRule(
                    rule,
                    host.pattern(),
                    path.pattern(),
                    valid
            );
        }

        private boolean matches(RewriteStage stage, String method, String host, String path, HttpRequest request) {
            if (!valid) {
                return false;
            }
            var when = rule.when();
            if (when == null) {
                return false;
            }
            Set<RewriteStage> configuredStages = when.stages();
            if (configuredStages != null && !configuredStages.contains(stage)) {
                return false;
            }
            Set<String> configuredMethods = when.methods();
            if (configuredMethods != null
                    && !configuredMethods.isEmpty()
                    && !configuredMethods.contains(method.toUpperCase(Locale.ROOT))) {
                return false;
            }
            if (hostPattern != null && !hostPattern.matcher(host).find()) {
                return false;
            }
            if (pathPattern != null && !pathPattern.matcher(path).find()) {
                return false;
            }
            Map<String, String> requiredHeaders = when.headerEquals();
            if (requiredHeaders != null) {
                for (Map.Entry<String, String> entry : requiredHeaders.entrySet()) {
                    String current = request.headers().get(entry.getKey());
                    if (current == null || !current.equals(entry.getValue())) {
                        return false;
                    }
                }
            }
            return true;
        }

        private static PatternCompileResult compilePattern(String regex, String ruleId, String fieldName) {
            if (regex == null || regex.isBlank()) {
                return new PatternCompileResult(null, true);
            }
            try {
                return new PatternCompileResult(Pattern.compile(regex), true);
            } catch (PatternSyntaxException e) {
                LOGGER.warn("Invalid rewrite regex for rule '{}' field '{}': {} ({})",
                        ruleId, fieldName, regex, e.getMessage());
                return new PatternCompileResult(null, false);
            }
        }
    }

    private record PatternCompileResult(Pattern pattern, boolean valid) {
    }
}
