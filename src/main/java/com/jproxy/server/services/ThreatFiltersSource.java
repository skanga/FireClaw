package com.jproxy.server.services;

import com.jproxy.server.config.RequestRewriteRule;
import com.jproxy.server.config.RewriteStage;
import com.jproxy.server.threat.ThreatData;
import com.jproxy.server.threat.ThreatLogger;
import com.jproxy.server.threat.ThreatRules;
import com.jproxy.server.util.Utf8ChunkDecoder;
import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import io.netty.channel.ChannelHandlerContext;
import io.netty.channel.ChannelId;
import io.netty.handler.codec.http.DefaultFullHttpResponse;
import io.netty.handler.codec.http.HttpContent;
import io.netty.handler.codec.http.HttpHeaderNames;
import io.netty.handler.codec.http.HttpHeaderValues;
import io.netty.handler.codec.http.HttpHeaders;
import io.netty.handler.codec.http.HttpMethod;
import io.netty.handler.codec.http.HttpObject;
import io.netty.handler.codec.http.HttpRequest;
import io.netty.handler.codec.http.HttpResponse;
import io.netty.handler.codec.http.HttpResponseStatus;
import io.netty.handler.codec.http.HttpVersion;
import io.netty.handler.codec.http.LastHttpContent;
import io.netty.util.Attribute;
import io.netty.util.AttributeKey;
import org.littleshoot.proxy.HttpFilters;
import org.littleshoot.proxy.HttpFiltersAdapter;
import org.littleshoot.proxy.HttpFiltersSourceAdapter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;

import static com.jproxy.server.config.ConfigData.DEFAULT_SCAN_OVERLAP_BYTES;

public final class ThreatFiltersSource extends HttpFiltersSourceAdapter {
    private static final Logger LOGGER = LoggerFactory.getLogger(ThreatFiltersSource.class);
    private static final String HEALTH_PATH = "/_jproxy/health";
    private static final byte[] HEALTH_BODY = "{\"status\":\"ok\"}\n".getBytes(StandardCharsets.UTF_8);
    private static final AttributeKey<Boolean> CONNECTION_PERMIT_HELD =
            AttributeKey.valueOf("jproxy.connectionPermitHeld");

    private final ThreatLogger threatLogger;
    private final int maxScanBytes;
    private final int scanOverlapBytes;
    private final Semaphore connectionPermits;
    private final RequestRewriter requestRewriter;
    private final ConcurrentHashMap<ChannelId, Boolean> trackedChannels = new ConcurrentHashMap<>();

    public ThreatFiltersSource(ThreatLogger threatLogger, int maxScanBytes) {
        this(threatLogger, maxScanBytes, DEFAULT_SCAN_OVERLAP_BYTES, Integer.MAX_VALUE);
    }

    public ThreatFiltersSource(ThreatLogger threatLogger, int maxScanBytes, int maxConcurrentConnections) {
        this(threatLogger, maxScanBytes, DEFAULT_SCAN_OVERLAP_BYTES, maxConcurrentConnections);
    }

    public ThreatFiltersSource(
            ThreatLogger threatLogger,
            int maxScanBytes,
            int scanOverlapBytes,
            int maxConcurrentConnections
    ) {
        this(threatLogger, maxScanBytes, scanOverlapBytes, maxConcurrentConnections, List.of());
    }

    public ThreatFiltersSource(
            ThreatLogger threatLogger,
            int maxScanBytes,
            int scanOverlapBytes,
            int maxConcurrentConnections,
            List<RequestRewriteRule> rewriteRules
    ) {
        this.threatLogger = threatLogger;
        this.maxScanBytes = maxScanBytes;
        this.scanOverlapBytes = Math.max(0, Math.min(scanOverlapBytes, maxScanBytes));
        this.connectionPermits = new Semaphore(Math.max(1, maxConcurrentConnections), true);
        this.requestRewriter = new RequestRewriter(rewriteRules);
    }

    @Override
    public HttpFilters filterRequest(HttpRequest originalRequest, ChannelHandlerContext ctx) {
        boolean permitGranted = tryAcquireConnectionPermit(ctx);
        return new ThreatFilters(
                originalRequest,
                ctx,
                threatLogger,
                maxScanBytes,
                scanOverlapBytes,
                permitGranted,
                requestRewriter
        );
    }

    @Override
    public int getMaximumRequestBufferSizeInBytes() {
        return maxScanBytes;
    }

    @Override
    public int getMaximumResponseBufferSizeInBytes() {
        return maxScanBytes;
    }

    private boolean tryAcquireConnectionPermit(ChannelHandlerContext ctx) {
        if (ctx == null || ctx.channel() == null) {
            return true;
        }

        Attribute<Boolean> permitAttr = ctx.channel().attr(CONNECTION_PERMIT_HELD);
        if (Boolean.TRUE.equals(permitAttr.get())) {
            return true;
        }

        if (!connectionPermits.tryAcquire()) {
            return false;
        }

        Boolean existing = permitAttr.setIfAbsent(Boolean.TRUE);
        if (existing == null) {
            ChannelId channelId = ctx.channel().id();
            trackedChannels.put(channelId, Boolean.TRUE);
            // Tie permit release to channel close so leaked handlers cannot exhaust the
            // global semaphore across long-lived traffic.
            ctx.channel().closeFuture().addListener(future -> {
                Boolean held = permitAttr.getAndSet(Boolean.FALSE);
                if (Boolean.TRUE.equals(held) && trackedChannels.remove(channelId) != null) {
                    connectionPermits.release();
                }
            });
            return true;
        }

        connectionPermits.release();
        return true;
    }

    private static final class ThreatFilters extends HttpFiltersAdapter {
        private final ThreatLogger threatLogger;
        private final int maxScanBytes;
        private final boolean permitGranted;
        private final RequestRewriter requestRewriter;
        private final ChannelHandlerContext channelContext;
        private final String source;
        private final String dest;
        private final String protocol;
        private final int overlapBytes;
        private int outboundScannedChars;
        private int inboundScannedChars;
        private String outboundTail = "";
        private String inboundTail = "";
        private final Utf8ChunkDecoder outboundUtf8Decoder = new Utf8ChunkDecoder();
        private final Utf8ChunkDecoder inboundUtf8Decoder = new Utf8ChunkDecoder();

        private ThreatFilters(
                HttpRequest originalRequest,
                ChannelHandlerContext ctx,
                ThreatLogger threatLogger,
                int maxScanBytes,
                int scanOverlapBytes,
                boolean permitGranted,
                RequestRewriter requestRewriter
        ) {
            super(originalRequest, ctx);
            this.threatLogger = threatLogger;
            this.maxScanBytes = maxScanBytes;
            this.permitGranted = permitGranted;
            this.requestRewriter = requestRewriter;
            this.channelContext = ctx;
            this.source = resolveSource(ctx);
            this.dest = resolveDest(originalRequest);
            this.protocol = inferProtocol(originalRequest);
            this.overlapBytes = Math.max(0, Math.min(scanOverlapBytes, maxScanBytes));
        }

        @Override
        public io.netty.handler.codec.http.HttpResponse clientToProxyRequest(HttpObject httpObject) {
            if (httpObject instanceof HttpRequest request && isHealthProbeRequest(request)) {
                return healthResponse(request.method());
            }
            if (!permitGranted) {
                return connectionLimitExceededResponse();
            }
            return null;
        }

        @Override
        public io.netty.handler.codec.http.HttpResponse proxyToServerRequest(HttpObject httpObject) {
            if (!permitGranted) {
                return connectionLimitExceededResponse();
            }
            if (httpObject instanceof HttpRequest request) {
                RewriteStage stage = request.method() == HttpMethod.CONNECT ? RewriteStage.CONNECT : RewriteStage.REQUEST;
                requestRewriter.apply(request, stage, channelContext);
            }
            scanHttpObject(httpObject, "outbound");
            return null;
        }

        @Override
        public HttpObject serverToProxyResponse(HttpObject httpObject) {
            scanHttpObject(httpObject, "inbound");
            return httpObject;
        }

        @Override
        public HttpObject proxyToClientResponse(HttpObject httpObject) {
            return httpObject;
        }

        private static io.netty.handler.codec.http.HttpResponse connectionLimitExceededResponse() {
            byte[] body = "Connection limit reached".getBytes(StandardCharsets.UTF_8);
            DefaultFullHttpResponse response = new DefaultFullHttpResponse(
                    HttpVersion.HTTP_1_1,
                    HttpResponseStatus.SERVICE_UNAVAILABLE,
                    Unpooled.wrappedBuffer(body)
            );
            response.headers().set(HttpHeaderNames.CONTENT_TYPE, "text/plain; charset=utf-8");
            response.headers().setInt(HttpHeaderNames.CONTENT_LENGTH, body.length);
            response.headers().set(HttpHeaderNames.CONNECTION, HttpHeaderValues.CLOSE);
            return response;
        }

        private static io.netty.handler.codec.http.HttpResponse healthResponse(HttpMethod method) {
            boolean headRequest = method == HttpMethod.HEAD;
            DefaultFullHttpResponse response = new DefaultFullHttpResponse(
                    HttpVersion.HTTP_1_1,
                    HttpResponseStatus.OK,
                    headRequest ? Unpooled.EMPTY_BUFFER : Unpooled.wrappedBuffer(HEALTH_BODY)
            );
            response.headers().set(HttpHeaderNames.CONTENT_TYPE, "application/json; charset=utf-8");
            response.headers().setInt(HttpHeaderNames.CONTENT_LENGTH, headRequest ? 0 : HEALTH_BODY.length);
            response.headers().set(HttpHeaderNames.CONNECTION, HttpHeaderValues.CLOSE);
            return response;
        }

        private static boolean isHealthProbeRequest(HttpRequest request) {
            HttpMethod method = request.method();
            if (method != HttpMethod.GET && method != HttpMethod.HEAD) {
                return false;
            }
            String uri = request.uri();
            if (uri == null || uri.isBlank()) {
                return false;
            }
            if (HEALTH_PATH.equals(uri)) {
                return true;
            }
            try {
                URI parsed = URI.create(uri);
                return HEALTH_PATH.equals(parsed.getPath());
            } catch (Exception ignored) {
                return false;
            }
        }

        private void scanHttpObject(HttpObject httpObject, String direction) {
            Utf8ChunkDecoder decoder = "outbound".equals(direction) ? outboundUtf8Decoder : inboundUtf8Decoder;
            String text = extractText(httpObject, decoder);
            if (text.isEmpty()) {
                return;
            }

            int scanned = "outbound".equals(direction) ? outboundScannedChars : inboundScannedChars;
            int remaining = maxScanBytes - scanned;
            if (remaining <= 0) {
                return;
            }

            // Truncate scanning (but not forwarding) to cap regex work per stream.
            String limited = text.length() > remaining ? text.substring(0, remaining) : text;
            String tail = "outbound".equals(direction) ? outboundTail : inboundTail;
            // Prefix each chunk with the previous tail so signatures split at chunk
            // boundaries still match.
            String scanInput = tail + limited;
            List<ThreatData> threatData = ThreatRules.scan(scanInput, direction, source, dest, scanInput.length(), protocol);
            for (ThreatData currThreat : threatData) {
                try {
                    threatLogger.emit(currThreat);
                } catch (Exception e) {
                    LOGGER.warn("Failed to emit threat event", e);
                }
            }

            if ("outbound".equals(direction)) {
                outboundScannedChars += limited.length();
                outboundTail = tailOf(scanInput, overlapBytes);
            } else {
                inboundScannedChars += limited.length();
                inboundTail = tailOf(scanInput, overlapBytes);
            }
        }

        private static String tailOf(String text, int maxChars) {
            if (maxChars <= 0 || text.isEmpty()) {
                return "";
            }
            if (text.length() <= maxChars) {
                return text;
            }
            return text.substring(text.length() - maxChars);
        }

        private static String extractText(HttpObject httpObject, Utf8ChunkDecoder utf8Decoder) {
            if (httpObject instanceof HttpRequest request) {
                StringBuilder builder = new StringBuilder();
                builder.append(request.method())
                        .append(" ")
                        .append(request.uri())
                        .append(" ")
                        .append(request.protocolVersion())
                        .append("\r\n")
                        .append(headersToText(request.headers()));
                if (httpObject instanceof HttpContent content) {
                    builder.append(contentToText(content, utf8Decoder));
                }
                return builder.toString();
            }
            if (httpObject instanceof HttpResponse response) {
                StringBuilder builder = new StringBuilder();
                builder.append(response.protocolVersion())
                        .append(" ")
                        .append(response.status())
                        .append("\r\n")
                        .append(headersToText(response.headers()));
                if (httpObject instanceof HttpContent content) {
                    builder.append(contentToText(content, utf8Decoder));
                }
                return builder.toString();
            }
            if (httpObject instanceof HttpContent content) {
                return contentToText(content, utf8Decoder);
            }
            return "";
        }

        private static String contentToText(HttpContent content, Utf8ChunkDecoder utf8Decoder) {
            ByteBuf byteBuf = content.content();
            StringBuilder builder = new StringBuilder();
            if (byteBuf != null && byteBuf.isReadable()) {
                byte[] bytes = new byte[byteBuf.readableBytes()];
                byteBuf.getBytes(byteBuf.readerIndex(), bytes);
                builder.append(utf8Decoder.decode(bytes, 0, bytes.length));
            }
            if (content instanceof LastHttpContent) {
                builder.append(utf8Decoder.finish());
            }
            return builder.toString();
        }

        private static String headersToText(HttpHeaders headers) {
            StringBuilder builder = new StringBuilder();
            for (String name : headers.names()) {
                List<String> values = headers.getAll(name);
                for (String value : values) {
                    builder.append(name).append(": ").append(value).append("\r\n");
                }
            }
            return builder.toString();
        }

        private static String resolveSource(ChannelHandlerContext ctx) {
            if (ctx == null || ctx.channel() == null) {
                return "";
            }
            if (ctx.channel().remoteAddress() instanceof InetSocketAddress address) {
                return address.getAddress() != null ? address.getAddress().getHostAddress() : address.getHostString();
            }
            return String.valueOf(ctx.channel().remoteAddress());
        }

        private static String resolveDest(HttpRequest request) {
            String uri = request.uri();
            if (request.method() == HttpMethod.CONNECT) {
                // CONNECT uses authority-form host:port; there is no full URI.
                return uri;
            }

            try {
                URI parsed = URI.create(uri);
                if (parsed.getHost() != null) {
                    int port = parsed.getPort();
                    if (port <= 0) {
                        port = "https".equalsIgnoreCase(parsed.getScheme()) ? 443 : 80;
                    }
                    return parsed.getHost() + ":" + port;
                }
            } catch (Exception ignored) {
                // Fall back to Host header parsing below.
            }

            // Absolute URI parsing may fail for origin-form requests; fall back to Host.
            String host = request.headers().get("Host");
            if (host == null || host.isBlank()) {
                return "unknown";
            }
            if (host.contains(":")) {
                return host;
            }
            return host + ":" + ("https".equals(inferProtocol(request)) ? 443 : 80);
        }

        private static String inferProtocol(HttpRequest request) {
            if (request.method() == HttpMethod.CONNECT) {
                return "https";
            }
            String uri = request.uri().toLowerCase(Locale.ROOT);
            if (uri.startsWith("http://")) {
                return "http";
            }
            if (uri.startsWith("https://")) {
                return "https";
            }
            // Relative URI typically means MITM-decoded HTTPS traffic in proxy context.
            return "https";
        }
    }
}
