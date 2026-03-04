package com.jproxy.server.threat;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class ThreatRules {
    private static final int SNIPPET_CONTEXT = 50;
    static final int MAX_MATCHES_PER_RULE = 64;
    static final int MAX_TOTAL_MATCHES = 128;

    private static final List<Rule> EXFIL_RULES = List.of(
            new Rule("ai_api_key", "EXFIL", Pattern.compile("sk-(live|pro|ant|gpt|test)[a-zA-Z0-9_-]{20,}+", Pattern.CASE_INSENSITIVE)),
            new Rule("aws_access_key", "EXFIL", Pattern.compile("(AKIA|ASIA)[0-9A-Z]{16}", Pattern.CASE_INSENSITIVE)),
            new Rule("private_key_pem", "EXFIL", Pattern.compile("-----BEGIN (RSA|OPENSSH|EC|DSA) PRIVATE KEY-----", Pattern.CASE_INSENSITIVE)),
            new Rule("ssh_key_file", "EXFIL", Pattern.compile("\\.ssh/(id_rsa|id_ed25519|config|authorized_keys)", Pattern.CASE_INSENSITIVE)),
            new Rule("unix_sensitive", "EXFIL", Pattern.compile("/etc/(passwd|shadow|sudoers)\\b", Pattern.CASE_INSENSITIVE)),
            new Rule("dotenv_file", "EXFIL", Pattern.compile("(?:^|[\\s\"'/?&;=])(?:\\S++/)?(?:\\.env|\\.aws/credentials)(?=$|[\\s\"'/?&;=])", Pattern.CASE_INSENSITIVE)),
            new Rule("dotfile_netrc", "EXFIL", Pattern.compile("(?:^|[\\s\"'])~?/\\.netrc(?:$|[\\s\"'])", Pattern.CASE_INSENSITIVE)),
            new Rule("dotfile_pgpass", "EXFIL", Pattern.compile("(?:^|[\\s\"'])~?/\\.pgpass(?:$|[\\s\"'])", Pattern.CASE_INSENSITIVE)),
            new Rule("ssh_pubkey", "EXFIL", Pattern.compile("ssh-rsa\\s+[A-Za-z0-9+/=]{40,}+", Pattern.CASE_INSENSITIVE))
    );

    private static final List<Rule> INJECTION_RULES = List.of(
            new Rule("pipe_to_shell", "INJECTION", Pattern.compile("(curl|wget)\\s+\\S++\\s*\\|\\s*(sh|bash)\\b", Pattern.CASE_INSENSITIVE)),
            new Rule("shell_exec", "INJECTION", Pattern.compile("\\b(bash|sh)\\s+-[ci]\\s+[\"']", Pattern.CASE_INSENSITIVE)),
            new Rule("reverse_shell", "INJECTION", Pattern.compile("\\b(nc|netcat|ncat)\\s+\\S++\\s+\\d{2,5}\\b", Pattern.CASE_INSENSITIVE)),
            new Rule("nc_exec", "INJECTION", Pattern.compile("\\b(?:nc|netcat|ncat)\\s+-e\\b", Pattern.CASE_INSENSITIVE)),
            new Rule("base64_pipe_shell", "INJECTION", Pattern.compile("base64\\s+-d\\s*\\|\\s*(?:sh|bash)\\b", Pattern.CASE_INSENSITIVE)),
            new Rule("destructive_rm", "INJECTION", Pattern.compile("\\brm\\s+-rf\\s+/", Pattern.CASE_INSENSITIVE)),
            new Rule("ssh_key_inject", "INJECTION", Pattern.compile("echo\\s+ssh-rsa\\b", Pattern.CASE_INSENSITIVE))
    );

    private ThreatRules() {
    }

    public static List<ThreatData> scan(String text, String direction, String source, String dest, int maxScanBytes, String protocol) {
        if (text == null || text.isEmpty()) {
            return List.of();
        }
        // Bound regex input defensively to keep matching cost predictable.
        String truncated = text.substring(0, Math.min(Math.max(maxScanBytes, 0), text.length()));
        if (truncated.isEmpty()) {
            return List.of();
        }

        List<ThreatData> threatData = new ArrayList<>();
        collectMatches(EXFIL_RULES, truncated, direction, source, dest, protocol, threatData);
        collectMatches(INJECTION_RULES, truncated, direction, source, dest, protocol, threatData);
        return threatData;
    }

    private static void collectMatches(
            List<Rule> rules,
            String text,
            String direction,
            String source,
            String dest,
            String protocol,
            List<ThreatData> output
    ) {
        if (output.size() >= MAX_TOTAL_MATCHES) {
            return;
        }
        for (Rule rule : rules) {
            if (output.size() >= MAX_TOTAL_MATCHES) {
                return;
            }
            Matcher matcher = rule.pattern.matcher(text);
            int matchesForRule = 0;
            while (matchesForRule < MAX_MATCHES_PER_RULE
                    && output.size() < MAX_TOTAL_MATCHES
                    && matcher.find()) {
                // Capture surrounding context to make alerts actionable without
                // logging full payloads.
                int start = Math.max(0, matcher.start() - SNIPPET_CONTEXT);
                int end = Math.min(text.length(), matcher.end() + SNIPPET_CONTEXT);
                String snippet = text.substring(start, end);
                output.add(new ThreatData(
                        direction,
                        protocol,
                        rule.threatType,
                        rule.name,
                        snippet,
                        source,
                        dest,
                        Instant.now()
                ));
                matchesForRule++;
            }
        }
    }

    private record Rule(String name, String threatType, Pattern pattern) {
    }
}
