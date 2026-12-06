package dev.frizensqd.envshield.scanner;

import java.util.Objects;

/**
 * Structured representation of a detected secret or high-entropy credential leak.
 */
public record Finding(
        String file,
        int line,
        int column,
        String ruleId,
        String ruleName,
        Severity severity,
        String maskedPreview,
        double entropy,
        String remediation
) implements Comparable<Finding> {

    public Finding {
        Objects.requireNonNull(file, "file");
        Objects.requireNonNull(ruleId, "ruleId");
        Objects.requireNonNull(ruleName, "ruleName");
        Objects.requireNonNull(severity, "severity");
        Objects.requireNonNull(maskedPreview, "maskedPreview");
        Objects.requireNonNull(remediation, "remediation");
        if (line < 1) {
            throw new IllegalArgumentException("line must be >= 1");
        }
        if (column < 1) {
            throw new IllegalArgumentException("column must be >= 1");
        }
    }

    @Override
    public int compareTo(Finding other) {
        int cmp = this.file.compareTo(other.file);
        if (cmp != 0) {
            return cmp;
        }
        cmp = Integer.compare(this.line, other.line);
        if (cmp != 0) {
            return cmp;
        }
        cmp = Integer.compare(this.column, other.column);
        if (cmp != 0) {
            return cmp;
        }
        cmp = Integer.compare(other.severity.weight(), this.severity.weight());
        if (cmp != 0) {
            return cmp;
        }
        return this.ruleId.compareTo(other.ruleId);
    }
}
