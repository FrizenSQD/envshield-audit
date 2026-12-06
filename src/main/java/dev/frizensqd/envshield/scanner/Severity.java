package dev.frizensqd.envshield.scanner;

import java.util.Locale;

/**
 * Severity classification for detected secrets and audit findings.
 */
public enum Severity {
    LOW(1, "low", "note"),
    MEDIUM(2, "medium", "warning"),
    HIGH(3, "high", "error"),
    CRITICAL(4, "critical", "error");

    private final int weight;
    private final String label;
    private final String sarifLevel;

    Severity(int weight, String label, String sarifLevel) {
        this.weight = weight;
        this.label = label;
        this.sarifLevel = sarifLevel;
    }

    public int weight() {
        return weight;
    }

    public String label() {
        return label;
    }

    public String sarifLevel() {
        return sarifLevel;
    }

    public boolean meetsMinimum(Severity minimum) {
        return this.weight >= minimum.weight;
    }

    public static Severity parse(String raw) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("Severity must not be empty");
        }
        return switch (raw.trim().toLowerCase(Locale.ROOT)) {
            case "low" -> LOW;
            case "medium", "med" -> MEDIUM;
            case "high" -> HIGH;
            case "critical", "crit" -> CRITICAL;
            default -> throw new IllegalArgumentException(
                    "Invalid severity '" + raw + "'. Expected one of: low, medium, high, critical");
        };
    }
}
