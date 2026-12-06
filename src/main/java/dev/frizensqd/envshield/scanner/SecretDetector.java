package dev.frizensqd.envshield.scanner;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Multi-engine secret detector combining 22 curated signature rules with
 * Shannon entropy analysis and placeholder allowlist suppression.
 */
public final class SecretDetector {

    public static final String GENERIC_ENTROPY_RULE_ID = "GENERIC_HIGH_ENTROPY_SECRET";
    public static final String GENERIC_ENTROPY_RULE_NAME = "High-Entropy Secret Assignment";

    private static final double DEFAULT_ENTROPY_THRESHOLD = 4.2;
    private static final double HIGH_SEVERITY_ENTROPY_THRESHOLD = 4.5;
    private static final double HEX_ENTROPY_THRESHOLD = 3.5;
    private static final int MIN_ENTROPY_VALUE_LENGTH = 16;

    private static final Pattern SUPPRESSION_MARKER = Pattern.compile(
            "(?i)(?:envshield[:\\-]ignore|pragma:\\s*allowlist\\s+secret)");

    private static final Pattern GENERIC_ASSIGNMENT = Pattern.compile(
            "(?i)(?:^|[\\s,;(\\[{])(?:export\\s+)?([\"']?[A-Za-z0-9_.-]*"
                    + "(?:SECRET|TOKEN|API[_-]?KEY|APIKEY|PASSWORD|PASSWD|PRIVATE[_-]?KEY|"
                    + "ACCESS[_-]?KEY|AUTH[_-]?KEY|CLIENT[_-]?SECRET|SIGNING[_-]?KEY|"
                    + "ENCRYPTION[_-]?KEY|WEBHOOK[_-]?SECRET)"
                    + "[A-Za-z0-9_.-]*[\"']?)\\s*[:=]\\s*([\"']?)([^\\s\"'#;,(){}\\[\\]]{12,})\\2");

    private static final Pattern CODE_PROPERTY_CHAIN = Pattern.compile(
            "^[A-Za-z_][A-Za-z0-9_]*(?:\\.[A-Za-z_][A-Za-z0-9_]*)+$");

    private static final Pattern DB_URI_PASSWORD_EXTRACT = Pattern.compile(
            "^[a-zA-Z0-9+.-]+://[^:@/]+:([^@/]+)@");

    private static final List<SecretRule> DEFAULT_RULES = buildDefaultRules();

    private final List<SecretRule> rules;

    public SecretDetector() {
        this(DEFAULT_RULES);
    }

    public SecretDetector(List<SecretRule> rules) {
        this.rules = List.copyOf(rules);
    }

    public List<SecretRule> rules() {
        return rules;
    }

    /**
     * Scans a full text document line-by-line and returns all detected findings.
     */
    public List<Finding> scanContent(String fileLabel, String content) {
        if (content == null || content.isEmpty()) {
            return List.of();
        }
        List<Finding> findings = new ArrayList<>();
        String[] lines = content.split("\\R", -1);
        for (int i = 0; i < lines.length; i++) {
            scanLine(fileLabel, i + 1, lines[i], findings);
        }
        Collections.sort(findings);
        return findings;
    }

    /**
     * Scans a single line and appends any detected findings to {@code out}.
     */
    public void scanLine(String fileLabel, int lineNumber, String line, List<Finding> out) {
        if (line == null || line.isBlank()) {
            return;
        }
        if (SUPPRESSION_MARKER.matcher(line).find()) {
            return;
        }

        List<Span> matchedSpans = new ArrayList<>();

        for (SecretRule rule : rules) {
            Matcher matcher = rule.pattern().matcher(line);
            while (matcher.find()) {
                int group = rule.secretGroup() <= matcher.groupCount() ? rule.secretGroup() : 0;
                String candidate = matcher.group(group);
                if (candidate == null || candidate.isEmpty()) {
                    continue;
                }
                int start = matcher.start(group);
                int end = matcher.end(group);

                if (overlapsExisting(matchedSpans, start, end)) {
                    continue;
                }

                if ("DB_CONNECTION_URI".equals(rule.id())) {
                    String dbPass = extractDbPassword(candidate);
                    if (dbPass == null || dbPass.isBlank() || EntropyAnalyzer.isPlaceholder(dbPass)) {
                        continue;
                    }
                    double passEntropy = EntropyAnalyzer.roundEntropy(EntropyAnalyzer.shannonEntropy(dbPass));
                    matchedSpans.add(new Span(start, end));
                    out.add(new Finding(
                            fileLabel,
                            lineNumber,
                            start + 1,
                            rule.id(),
                            rule.name(),
                            rule.severity(),
                            EntropyAnalyzer.maskSecret(candidate),
                            passEntropy,
                            rule.remediation()
                    ));
                    continue;
                }

                if (!"PEM_PRIVATE_KEY".equals(rule.id()) && EntropyAnalyzer.isPlaceholder(candidate)) {
                    continue;
                }

                double entropy = EntropyAnalyzer.shannonEntropy(candidate);
                if (rule.minEntropy() > 0.0 && entropy < rule.minEntropy()) {
                    continue;
                }

                matchedSpans.add(new Span(start, end));
                out.add(new Finding(
                        fileLabel,
                        lineNumber,
                        start + 1,
                        rule.id(),
                        rule.name(),
                        rule.severity(),
                        EntropyAnalyzer.maskSecret(candidate),
                        EntropyAnalyzer.roundEntropy(entropy),
                        rule.remediation()
                ));
            }
        }

        detectGenericHighEntropy(fileLabel, lineNumber, line, matchedSpans, out);
    }

    private void detectGenericHighEntropy(
            String fileLabel,
            int lineNumber,
            String line,
            List<Span> matchedSpans,
            List<Finding> out
    ) {
        Matcher matcher = GENERIC_ASSIGNMENT.matcher(line);
        while (matcher.find()) {
            String keyName = stripQuotes(matcher.group(1));
            String quote = matcher.group(2);
            String value = matcher.group(3);
            int valStart = matcher.start(3);
            int valEnd = matcher.end(3);

            if (overlapsExisting(matchedSpans, valStart, valEnd)) {
                continue;
            }
            if (value == null || value.length() < MIN_ENTROPY_VALUE_LENGTH) {
                continue;
            }
            if (quote.isEmpty()) {
                if (valEnd < line.length() && line.charAt(valEnd) == '(') {
                    continue;
                }
                if (CODE_PROPERTY_CHAIN.matcher(value).matches()) {
                    continue;
                }
            }
            if (isLikelyPublicKeyName(keyName)) {
                continue;
            }
            if (EntropyAnalyzer.isPlaceholder(value)
                    || EntropyAnalyzer.isNonSecretStructure(value)
                    || EntropyAnalyzer.isUuid(value)) {
                continue;
            }

            double entropy = EntropyAnalyzer.shannonEntropy(value);
            boolean isHex = EntropyAnalyzer.isHexString(value);
            boolean triggered = (isHex && value.length() >= 32 && entropy >= HEX_ENTROPY_THRESHOLD)
                    || (!isHex && entropy >= DEFAULT_ENTROPY_THRESHOLD);

            if (!triggered) {
                continue;
            }

            Severity severity = (entropy >= HIGH_SEVERITY_ENTROPY_THRESHOLD && value.length() >= 24)
                    || (isHex && value.length() >= 40 && entropy >= 3.7)
                    ? Severity.HIGH
                    : Severity.MEDIUM;

            matchedSpans.add(new Span(valStart, valEnd));
            out.add(new Finding(
                    fileLabel,
                    lineNumber,
                    valStart + 1,
                    GENERIC_ENTROPY_RULE_ID,
                    GENERIC_ENTROPY_RULE_NAME + " (" + keyName + ")",
                    severity,
                    EntropyAnalyzer.maskSecret(value),
                    EntropyAnalyzer.roundEntropy(entropy),
                    "Rotate the credential, remove it from version control, and store it in an encrypted .env.vault or secret manager."
            ));
        }
    }

    private static boolean isLikelyPublicKeyName(String keyName) {
        String lower = keyName.toLowerCase(Locale.ROOT);
        return lower.contains("public_key")
                || lower.contains("pubkey")
                || lower.contains("token_url")
                || lower.contains("token_uri")
                || lower.contains("token_type")
                || lower.contains("token_ttl")
                || lower.contains("token_expiry")
                || lower.contains("secret_path")
                || lower.contains("secret_file");
    }

    private static String stripQuotes(String raw) {
        if (raw == null || raw.length() < 2) {
            return raw == null ? "" : raw;
        }
        char first = raw.charAt(0);
        char last = raw.charAt(raw.length() - 1);
        if ((first == '"' && last == '"') || (first == '\'' && last == '\'')) {
            return raw.substring(1, raw.length() - 1);
        }
        return raw;
    }

    private static String extractDbPassword(String uri) {
        Matcher m = DB_URI_PASSWORD_EXTRACT.matcher(uri);
        return m.find() ? m.group(1) : null;
    }

    private static boolean overlapsExisting(List<Span> spans, int start, int end) {
        for (Span s : spans) {
            if (start < s.end && end > s.start) {
                return true;
            }
        }
        return false;
    }

    private record Span(int start, int end) {
    }

    private static List<SecretRule> buildDefaultRules() {
        List<SecretRule> list = new ArrayList<>();

        list.add(SecretRule.of(
                "ANTHROPIC_API_KEY",
                "Anthropic API Key",
                Severity.CRITICAL,
                "\\bsk-ant-api\\d{2}-[A-Za-z0-9_-]{20,}\\b",
                0,
                3.5,
                "Revoke the Anthropic key in the Anthropic Console and inject it via environment variables."
        ));

        list.add(SecretRule.of(
                "OPENAI_API_KEY",
                "OpenAI API Key",
                Severity.CRITICAL,
                "\\bsk-(?:proj-[A-Za-z0-9_-]{20,}|svcacct-[A-Za-z0-9_-]{20,}|(?!ant-)[A-Za-z0-9]{32,})\\b",
                0,
                3.5,
                "Revoke the OpenAI API key immediately in the OpenAI dashboard and rotate credentials."
        ));

        list.add(SecretRule.of(
                "GITHUB_PAT_CLASSIC",
                "GitHub Personal Access Token (Classic)",
                Severity.CRITICAL,
                "\\bghp_[A-Za-z0-9]{36}\\b",
                0,
                3.5,
                "Revoke the token in GitHub Settings -> Developer Settings -> Personal Access Tokens."
        ));

        list.add(SecretRule.of(
                "GITHUB_PAT_FINE_GRAINED",
                "GitHub Fine-Grained Personal Access Token",
                Severity.CRITICAL,
                "\\bgithub_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}\\b",
                0,
                3.5,
                "Revoke the fine-grained PAT in GitHub Developer Settings and issue a least-privilege replacement."
        ));

        list.add(SecretRule.of(
                "GITHUB_OAUTH_TOKEN",
                "GitHub OAuth Access Token",
                Severity.CRITICAL,
                "\\bgho_[A-Za-z0-9]{36}\\b",
                0,
                3.5,
                "Revoke the OAuth token and audit GitHub OAuth app authorizations."
        ));

        list.add(SecretRule.of(
                "GITHUB_APP_TOKEN",
                "GitHub App / Server-to-Server Token",
                Severity.HIGH,
                "\\b(?:ghu|ghs|ghr)_[A-Za-z0-9]{36}\\b",
                0,
                3.5,
                "Rotate the GitHub App credentials and avoid persisting short-lived installation tokens."
        ));

        list.add(SecretRule.of(
                "AWS_ACCESS_KEY_ID",
                "AWS Access Key ID",
                Severity.CRITICAL,
                "\\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\\b",
                0,
                3.0,
                "Deactivate and delete the AWS IAM access key and migrate to short-lived IAM roles or OIDC."
        ));

        list.add(SecretRule.of(
                "AWS_SECRET_ACCESS_KEY",
                "AWS Secret Access Key",
                Severity.CRITICAL,
                "(?i)(?:aws[_-]?secret[_-]?(?:access[_-]?)?key)\\s*[:=]\\s*[\"']?([A-Za-z0-9/+=]{40})[\"']?",
                1,
                3.8,
                "Rotate the AWS IAM secret access key immediately and inspect CloudTrail for unauthorized usage."
        ));

        list.add(SecretRule.of(
                "GCP_API_KEY",
                "Google Cloud API Key",
                Severity.HIGH,
                "\\bAIza[0-9A-Za-z_-]{35}\\b",
                0,
                3.5,
                "Restrict or regenerate the API key in Google Cloud Console -> APIs & Services -> Credentials."
        ));

        list.add(SecretRule.of(
                "STRIPE_LIVE_KEY",
                "Stripe Live Secret / Restricted Key",
                Severity.CRITICAL,
                "\\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\\b",
                0,
                3.4,
                "Roll the live Stripe API key immediately in the Stripe Dashboard and review recent charges."
        ));

        list.add(SecretRule.of(
                "STRIPE_TEST_KEY",
                "Stripe Test Secret / Restricted Key",
                Severity.MEDIUM,
                "\\b(?:sk|rk)_test_[0-9A-Za-z]{20,}\\b",
                0,
                3.2,
                "Remove Stripe test keys from source code and load them from local .env configuration."
        ));

        list.add(SecretRule.of(
                "SLACK_TOKEN",
                "Slack API Token",
                Severity.CRITICAL,
                "\\bxox(?:b|p|a|r|s)-[0-9A-Za-z-]{10,}\\b",
                0,
                3.2,
                "Revoke the exposed Slack token in Slack App Management and reinstall with a rotated token."
        ));

        list.add(SecretRule.of(
                "SLACK_WEBHOOK",
                "Slack Incoming Webhook URL",
                Severity.HIGH,
                "https://hooks\\.slack\\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}",
                0,
                3.2,
                "Regenerate the Slack Incoming Webhook URL and store it in CI/CD secrets."
        ));

        list.add(SecretRule.of(
                "DISCORD_BOT_TOKEN",
                "Discord Bot Token",
                Severity.CRITICAL,
                "\\b[MN][A-Za-z\\d]{23,26}\\.[A-Za-z\\d_-]{6}\\.[A-Za-z\\d_-]{27,38}\\b",
                0,
                3.8,
                "Reset the Discord bot token immediately in the Discord Developer Portal."
        ));

        list.add(SecretRule.of(
                "TELEGRAM_BOT_TOKEN",
                "Telegram Bot Token",
                Severity.HIGH,
                "\\b\\d{8,10}:[A-Za-z0-9_-]{35}\\b",
                0,
                3.5,
                "Revoke the Telegram bot token via @BotFather (/revoke) and update your secret store."
        ));

        list.add(SecretRule.of(
                "JWT_TOKEN",
                "JSON Web Token (JWT)",
                Severity.HIGH,
                "\\beyJ[A-Za-z0-9_-]{10,}\\.eyJ[A-Za-z0-9_-]{10,}\\.[A-Za-z0-9_-]{16,}\\b",
                0,
                3.8,
                "Invalidate the session or rotate the JWT signing secret if this token grants persistent access."
        ));

        list.add(SecretRule.of(
                "PEM_PRIVATE_KEY",
                "PEM Encoded Private Key",
                Severity.CRITICAL,
                "-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----",
                0,
                0.0,
                "Revoke the corresponding certificate/SSH key pair and purge the private key from Git history."
        ));

        list.add(SecretRule.of(
                "DB_CONNECTION_URI",
                "Database / Broker Connection URI with Password",
                Severity.CRITICAL,
                "\\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver)://[^\\s:@/\"']+:[^\\s@/\"']+@[^\\s/\"']+",
                0,
                0.0,
                "Rotate the database password and inject connection strings through encrypted secrets."
        ));

        list.add(SecretRule.of(
                "SENDGRID_API_KEY",
                "SendGrid API Key",
                Severity.HIGH,
                "\\bSG\\.[A-Za-z0-9_-]{22}\\.[A-Za-z0-9_-]{43}\\b",
                0,
                3.8,
                "Revoke the SendGrid API key in SendGrid Settings -> API Keys."
        ));

        list.add(SecretRule.of(
                "NPM_ACCESS_TOKEN",
                "npm Access Token",
                Severity.CRITICAL,
                "\\bnpm_[A-Za-z0-9]{36}\\b",
                0,
                3.5,
                "Revoke the npm token via 'npm token revoke' and enable 2FA for package publishing."
        ));

        list.add(SecretRule.of(
                "PYPI_API_TOKEN",
                "PyPI API Token",
                Severity.CRITICAL,
                "\\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,}\\b",
                0,
                3.6,
                "Revoke the PyPI API token in PyPI Account Settings and switch to Trusted Publishers (OIDC)."
        ));

        list.add(SecretRule.of(
                "HUGGINGFACE_TOKEN",
                "Hugging Face Access Token",
                Severity.HIGH,
                "\\bhf_[A-Za-z0-9]{34}\\b",
                0,
                3.4,
                "Revoke the Hugging Face token in User Settings -> Access Tokens."
        ));

        return List.copyOf(list);
    }
}
