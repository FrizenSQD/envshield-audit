package dev.frizensqd.envshield.scanner;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Shannon entropy calculation and placeholder allowlist heuristics to reduce false positives.
 */
public final class EntropyAnalyzer {

    private static final double LOG2 = Math.log(2.0);

    private static final Pattern HEX_ONLY = Pattern.compile("^[0-9a-fA-F]+$");
    private static final Pattern REPEATED_CHAR = Pattern.compile("(.)\\1{5,}");
    private static final Pattern ENV_VAR_REFERENCE = Pattern.compile(
            "^(\\$\\{[^}]+}|\\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\\{\\{[^}]+}})$");
    private static final Pattern ANGLE_PLACEHOLDER = Pattern.compile("^<[^>]+>$");
    private static final Pattern PATH_LIKE = Pattern.compile("^(/|[A-Za-z]:[/\\\\]|\\./|\\.\\./).*");
    private static final Pattern UUID_LIKE = Pattern.compile(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");

    private static final Set<String> PLACEHOLDER_SUBSTRINGS = Set.of(
            "your_api_key",
            "your-api-key",
            "your_secret",
            "your-secret",
            "your_token",
            "your-token",
            "your_password",
            "your-password",
            "your_key",
            "your-key",
            "example",
            "changeme",
            "change_me",
            "change-me",
            "replace_me",
            "replace-me",
            "placeholder",
            "dummy",
            "sample",
            "fake_secret",
            "fake-secret",
            "test_secret",
            "test-secret",
            "not_a_secret",
            "insert_here",
            "insert-here",
            "redacted",
            "todo",
            "fixme",
            "xxxx",
            "00000000",
            "12345678",
            "abcdefgh",
            "secret_here",
            "token_here",
            "password_here"
    );

    private static final Set<String> PLACEHOLDER_EXACT = Set.of(
            "password",
            "passwd",
            "secret",
            "token",
            "apikey",
            "api_key",
            "root",
            "admin",
            "postgres",
            "mysql",
            "redis",
            "guest",
            "user",
            "test",
            "local",
            "localhost",
            "development",
            "production",
            "true",
            "false",
            "null",
            "none",
            "empty"
    );

    private EntropyAnalyzer() {
    }

    /**
     * Computes Shannon entropy in bits per character: H = -sum(p_i * log2(p_i)).
     */
    public static double shannonEntropy(String value) {
        if (value == null || value.isEmpty()) {
            return 0.0;
        }
        Map<Character, Integer> counts = new HashMap<>();
        int length = value.length();
        for (int i = 0; i < length; i++) {
            counts.merge(value.charAt(i), 1, Integer::sum);
        }
        double entropy = 0.0;
        for (int count : counts.values()) {
            double probability = (double) count / length;
            entropy -= probability * (Math.log(probability) / LOG2);
        }
        return entropy;
    }

    /**
     * Returns true when a value is clearly a placeholder, template variable, or non-secret literal.
     */
    public static boolean isPlaceholder(String value) {
        if (value == null) {
            return true;
        }
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            return true;
        }
        if (ENV_VAR_REFERENCE.matcher(trimmed).matches()) {
            return true;
        }
        if (ANGLE_PLACEHOLDER.matcher(trimmed).matches()) {
            return true;
        }
        if (REPEATED_CHAR.matcher(trimmed).find()) {
            return true;
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);
        if (PLACEHOLDER_EXACT.contains(lower)) {
            return true;
        }
        for (String marker : PLACEHOLDER_SUBSTRINGS) {
            if (lower.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Returns true when a value looks like a local filesystem path or plain non-credential URL.
     */
    public static boolean isNonSecretStructure(String value) {
        if (value == null || value.isBlank()) {
            return true;
        }
        String trimmed = value.trim();
        if (PATH_LIKE.matcher(trimmed).matches()) {
            return true;
        }
        if ((trimmed.startsWith("http://") || trimmed.startsWith("https://"))
                && !trimmed.contains("@")
                && !trimmed.contains("hooks.slack.com")) {
            return true;
        }
        return false;
    }

    /**
     * Returns true if the string consists exclusively of hexadecimal characters.
     */
    public static boolean isHexString(String value) {
        return value != null && !value.isEmpty() && HEX_ONLY.matcher(value).matches();
    }

    /**
     * Returns true if the string matches a canonical UUID layout.
     */
    public static boolean isUuid(String value) {
        return value != null && UUID_LIKE.matcher(value).matches();
    }

    /**
     * Masks a secret value so that reports never expose the full credential.
     */
    public static String maskSecret(String secret) {
        if (secret == null || secret.isEmpty()) {
            return "****";
        }
        if (secret.startsWith("-----BEGIN ")) {
            return secret;
        }
        int schemeIdx = secret.indexOf("://");
        int atIdx = secret.indexOf('@');
        if (schemeIdx > 0 && atIdx > schemeIdx + 3) {
            int colonIdx = secret.indexOf(':', schemeIdx + 3);
            if (colonIdx > schemeIdx + 3 && colonIdx < atIdx) {
                return secret.substring(0, colonIdx + 1) + "****" + secret.substring(atIdx);
            }
        }
        int len = secret.length();
        if (len <= 10) {
            return "****";
        }
        int prefix = Math.min(6, Math.max(3, len / 6));
        int suffix = Math.min(4, Math.max(2, len / 8));
        if (prefix + suffix >= len - 2) {
            return secret.substring(0, 2) + "****" + secret.substring(len - 2);
        }
        return secret.substring(0, prefix) + "..." + secret.substring(len - suffix);
    }

    /**
     * Rounds entropy to two decimal places for clean display and serialization.
     */
    public static double roundEntropy(double entropy) {
        return Math.round(entropy * 100.0) / 100.0;
    }
}
