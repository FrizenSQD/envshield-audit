package dev.frizensqd.envshield.scanner;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Definition of a single signature-based secret detection rule.
 */
public record SecretRule(
        String id,
        String name,
        Severity severity,
        Pattern pattern,
        int secretGroup,
        double minEntropy,
        String remediation
) {
    public SecretRule {
        Objects.requireNonNull(id, "id");
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(severity, "severity");
        Objects.requireNonNull(pattern, "pattern");
        Objects.requireNonNull(remediation, "remediation");
        if (secretGroup < 0) {
            throw new IllegalArgumentException("secretGroup must be >= 0");
        }
    }

    public static SecretRule of(
            String id,
            String name,
            Severity severity,
            String regex,
            int secretGroup,
            double minEntropy,
            String remediation
    ) {
        return new SecretRule(id, name, severity, Pattern.compile(regex), secretGroup, minEntropy, remediation);
    }
}
