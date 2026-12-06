package dev.frizensqd.envshield.scanner;

import java.util.List;

/**
 * Aggregated output of a repository or file scan.
 */
public record ScanResult(
        String rootPath,
        List<Finding> findings,
        int filesScanned,
        int filesSkipped,
        long durationMs
) {
    public ScanResult {
        findings = List.copyOf(findings);
    }

    public long countBySeverity(Severity severity) {
        return findings.stream().filter(f -> f.severity() == severity).count();
    }
}
