package dev.frizensqd.envshield.report;

import dev.frizensqd.envshield.Version;
import dev.frizensqd.envshield.env.EnvDiff;
import dev.frizensqd.envshield.env.SchemaValidator;
import dev.frizensqd.envshield.scanner.Finding;
import dev.frizensqd.envshield.scanner.ScanResult;
import dev.frizensqd.envshield.scanner.Severity;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Formats scan, schema validation, and diff reports into human-readable ANSI tables,
 * machine-readable JSON, and SARIF 2.1.0 documents compatible with GitHub Code Scanning.
 */
public final class ReportFormatter {

    public static final String SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json";
    public static final String SARIF_VERSION = "2.1.0";

    private ReportFormatter() {
    }

    /**
     * Formats secret scan results as a styled terminal table.
     */
    public static String formatScanTable(ScanResult result, boolean useColor) {
        StringBuilder sb = new StringBuilder();
        sb.append(Ansi.style("EnvShield Secret Audit", useColor, Ansi.BOLD, Ansi.CYAN))
                .append("  ")
                .append(Ansi.style(result.rootPath(), useColor, Ansi.DIM))
                .append("\n\n");

        List<Finding> findings = result.findings();
        if (findings.isEmpty()) {
            if (result.filesScanned() == 0) {
                String reason = result.filesSkipped() > 0
                        ? String.format(Locale.ROOT, "All %d file(s) were skipped (size limit > 5 MiB, binary content, or ignore rules).", result.filesSkipped())
                        : "Target contains no scannable files.";
                sb.append(Ansi.style("NO FILES SCANNED", useColor, Ansi.BOLD, Ansi.YELLOW))
                        .append(' ').append(reason).append('\n');
            } else {
                sb.append(Ansi.style("PASS", useColor, Ansi.BOLD, Ansi.GREEN))
                        .append(" No secrets detected.\n");
            }
            sb.append(Ansi.style(
                    String.format(Locale.ROOT, "Scanned %d file(s), skipped %d file(s) in %d ms.",
                            result.filesScanned(), result.filesSkipped(), result.durationMs()),
                    useColor, Ansi.DIM))
                    .append('\n');
            return sb.toString();
        }

        int sevWidth = "SEVERITY".length();
        int ruleWidth = "RULE".length();
        int locWidth = "LOCATION".length();
        int entWidth = "ENTROPY".length();

        List<String[]> rows = new ArrayList<>(findings.size());
        for (Finding f : findings) {
            String sev = f.severity().name();
            String rule = f.ruleId();
            String loc = f.file() + ":" + f.line() + ":" + f.column();
            String ent = String.format(Locale.ROOT, "%.2f", f.entropy());
            String preview = truncate(f.maskedPreview(), 48);

            sevWidth = Math.max(sevWidth, sev.length());
            ruleWidth = Math.max(ruleWidth, rule.length());
            locWidth = Math.max(locWidth, Math.min(loc.length(), 48));
            entWidth = Math.max(entWidth, ent.length());

            rows.add(new String[]{sev, rule, truncateLeft(loc, 48), ent, preview, f.severity().name()});
        }

        String header = padRight("SEVERITY", sevWidth) + "  "
                + padRight("RULE", ruleWidth) + "  "
                + padRight("LOCATION", locWidth) + "  "
                + padRight("ENTROPY", entWidth) + "  "
                + "PREVIEW";
        sb.append(Ansi.style(header, useColor, Ansi.BOLD)).append('\n');
        sb.append(Ansi.style("-".repeat(Math.min(130, header.length() + 18)), useColor, Ansi.DIM)).append('\n');

        for (String[] row : rows) {
            Severity sev = Severity.valueOf(row[5]);
            String sevText = colorizeSeverity(padRight(row[0], sevWidth), sev, useColor);
            sb.append(sevText).append("  ")
                    .append(padRight(row[1], ruleWidth)).append("  ")
                    .append(padRight(row[2], locWidth)).append("  ")
                    .append(padRight(row[3], entWidth)).append("  ")
                    .append(Ansi.style(row[4], useColor, Ansi.YELLOW))
                    .append('\n');
        }

        sb.append('\n');
        sb.append(Ansi.style("Summary: ", useColor, Ansi.BOLD))
                .append(findings.size()).append(" finding(s) [")
                .append(colorizeSeverity("CRITICAL=" + result.countBySeverity(Severity.CRITICAL), Severity.CRITICAL, useColor))
                .append(", ")
                .append(colorizeSeverity("HIGH=" + result.countBySeverity(Severity.HIGH), Severity.HIGH, useColor))
                .append(", ")
                .append(colorizeSeverity("MEDIUM=" + result.countBySeverity(Severity.MEDIUM), Severity.MEDIUM, useColor))
                .append(", ")
                .append(colorizeSeverity("LOW=" + result.countBySeverity(Severity.LOW), Severity.LOW, useColor))
                .append("]\n");
        sb.append(Ansi.style(
                String.format(Locale.ROOT, "Scanned %d file(s), skipped %d file(s) in %d ms.",
                        result.filesScanned(), result.filesSkipped(), result.durationMs()),
                useColor, Ansi.DIM))
                .append('\n');
        return sb.toString();
    }

    /**
     * Formats secret scan results as structured JSON.
     */
    public static String formatScanJson(ScanResult result) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"tool\": {\n");
        sb.append("    \"name\": ").append(JsonWriter.quote(Version.NAME)).append(",\n");
        sb.append("    \"version\": ").append(JsonWriter.quote(Version.VERSION)).append('\n');
        sb.append("  },\n");
        sb.append("  \"rootPath\": ").append(JsonWriter.quote(result.rootPath())).append(",\n");
        String scanStatus = result.filesScanned() == 0
                ? "NO_FILES_SCANNED"
                : (result.findings().isEmpty() ? "PASS" : "FAIL");
        sb.append("  \"summary\": {\n");
        sb.append("    \"status\": ").append(JsonWriter.quote(scanStatus)).append(",\n");
        if (result.filesScanned() == 0) {
            String reason = result.filesSkipped() > 0
                    ? "All files skipped by size limit (> 5 MiB), binary check, or ignore filter"
                    : "No scannable files found";
            sb.append("    \"statusReason\": ").append(JsonWriter.quote(reason)).append(",\n");
        }
        sb.append("    \"filesScanned\": ").append(result.filesScanned()).append(",\n");
        sb.append("    \"filesSkipped\": ").append(result.filesSkipped()).append(",\n");
        sb.append("    \"durationMs\": ").append(result.durationMs()).append(",\n");
        sb.append("    \"totalFindings\": ").append(result.findings().size()).append(",\n");
        sb.append("    \"bySeverity\": {\n");
        sb.append("      \"critical\": ").append(result.countBySeverity(Severity.CRITICAL)).append(",\n");
        sb.append("      \"high\": ").append(result.countBySeverity(Severity.HIGH)).append(",\n");
        sb.append("      \"medium\": ").append(result.countBySeverity(Severity.MEDIUM)).append(",\n");
        sb.append("      \"low\": ").append(result.countBySeverity(Severity.LOW)).append('\n');
        sb.append("    }\n");
        sb.append("  },\n");
        sb.append("  \"findings\": [");

        List<Finding> findings = result.findings();
        if (!findings.isEmpty()) {
            sb.append('\n');
            for (int i = 0; i < findings.size(); i++) {
                Finding f = findings.get(i);
                sb.append("    {\n");
                sb.append("      \"file\": ").append(JsonWriter.quote(f.file())).append(",\n");
                sb.append("      \"line\": ").append(f.line()).append(",\n");
                sb.append("      \"column\": ").append(f.column()).append(",\n");
                sb.append("      \"ruleId\": ").append(JsonWriter.quote(f.ruleId())).append(",\n");
                sb.append("      \"ruleName\": ").append(JsonWriter.quote(f.ruleName())).append(",\n");
                sb.append("      \"severity\": ").append(JsonWriter.quote(f.severity().name())).append(",\n");
                sb.append("      \"maskedPreview\": ").append(JsonWriter.quote(f.maskedPreview())).append(",\n");
                sb.append("      \"entropy\": ").append(JsonWriter.formatDouble(f.entropy())).append(",\n");
                sb.append("      \"remediation\": ").append(JsonWriter.quote(f.remediation())).append('\n');
                sb.append("    }");
                if (i + 1 < findings.size()) {
                    sb.append(',');
                }
                sb.append('\n');
            }
            sb.append("  ");
        }
        sb.append("]\n");
        sb.append("}\n");
        return sb.toString();
    }

    /**
     * Formats secret scan results as a valid SARIF 2.1.0 report ready for GitHub Code Scanning.
     */
    public static String formatScanSarif(ScanResult result) {
        Map<String, Finding> uniqueRules = new LinkedHashMap<>();
        for (Finding f : result.findings()) {
            uniqueRules.putIfAbsent(f.ruleId(), f);
        }

        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"$schema\": ").append(JsonWriter.quote(SARIF_SCHEMA)).append(",\n");
        sb.append("  \"version\": ").append(JsonWriter.quote(SARIF_VERSION)).append(",\n");
        sb.append("  \"runs\": [\n");
        sb.append("    {\n");
        sb.append("      \"tool\": {\n");
        sb.append("        \"driver\": {\n");
        sb.append("          \"name\": ").append(JsonWriter.quote(Version.NAME)).append(",\n");
        sb.append("          \"version\": ").append(JsonWriter.quote(Version.VERSION)).append(",\n");
        sb.append("          \"informationUri\": ").append(JsonWriter.quote(Version.HOMEPAGE)).append(",\n");
        sb.append("          \"rules\": [");

        if (!uniqueRules.isEmpty()) {
            sb.append('\n');
            int idx = 0;
            int total = uniqueRules.size();
            for (Finding sample : uniqueRules.values()) {
                sb.append("            {\n");
                sb.append("              \"id\": ").append(JsonWriter.quote(sample.ruleId())).append(",\n");
                sb.append("              \"name\": ").append(JsonWriter.quote(sample.ruleId())).append(",\n");
                sb.append("              \"shortDescription\": {\n");
                sb.append("                \"text\": ").append(JsonWriter.quote(sample.ruleName())).append('\n');
                sb.append("              },\n");
                sb.append("              \"help\": {\n");
                sb.append("                \"text\": ").append(JsonWriter.quote(sample.remediation())).append('\n');
                sb.append("              },\n");
                sb.append("              \"defaultConfiguration\": {\n");
                sb.append("                \"level\": ").append(JsonWriter.quote(sample.severity().sarifLevel())).append('\n');
                sb.append("              }\n");
                sb.append("            }");
                if (++idx < total) {
                    sb.append(',');
                }
                sb.append('\n');
            }
            sb.append("          ");
        }
        sb.append("]\n");
        sb.append("        }\n");
        sb.append("      },\n");
        sb.append("      \"results\": [");

        List<Finding> findings = result.findings();
        if (!findings.isEmpty()) {
            sb.append('\n');
            for (int i = 0; i < findings.size(); i++) {
                Finding f = findings.get(i);
                String message = f.ruleName() + " detected (preview: " + f.maskedPreview()
                        + ", Shannon entropy: " + JsonWriter.formatDouble(f.entropy()) + "). " + f.remediation();
                sb.append("        {\n");
                sb.append("          \"ruleId\": ").append(JsonWriter.quote(f.ruleId())).append(",\n");
                sb.append("          \"level\": ").append(JsonWriter.quote(f.severity().sarifLevel())).append(",\n");
                sb.append("          \"message\": {\n");
                sb.append("            \"text\": ").append(JsonWriter.quote(message)).append('\n');
                sb.append("          },\n");
                sb.append("          \"locations\": [\n");
                sb.append("            {\n");
                sb.append("              \"physicalLocation\": {\n");
                sb.append("                \"artifactLocation\": {\n");
                sb.append("                  \"uri\": ").append(JsonWriter.quote(f.file().replace('\\', '/'))).append('\n');
                sb.append("                },\n");
                sb.append("                \"region\": {\n");
                sb.append("                  \"startLine\": ").append(f.line()).append(",\n");
                sb.append("                  \"startColumn\": ").append(f.column()).append('\n');
                sb.append("                }\n");
                sb.append("              }\n");
                sb.append("            }\n");
                sb.append("          ],\n");
                sb.append("          \"properties\": {\n");
                sb.append("            \"severity\": ").append(JsonWriter.quote(f.severity().name())).append(",\n");
                sb.append("            \"entropy\": ").append(JsonWriter.formatDouble(f.entropy())).append(",\n");
                sb.append("            \"maskedPreview\": ").append(JsonWriter.quote(f.maskedPreview())).append('\n');
                sb.append("          }\n");
                sb.append("        }");
                if (i + 1 < findings.size()) {
                    sb.append(',');
                }
                sb.append('\n');
            }
            sb.append("      ");
        }
        sb.append("],\n");
        String sarifStatus = result.filesScanned() == 0
                ? "NO_FILES_SCANNED"
                : (result.findings().isEmpty() ? "PASS" : "FAIL");
        sb.append("      \"properties\": {\n");
        sb.append("        \"status\": ").append(JsonWriter.quote(sarifStatus)).append(",\n");
        sb.append("        \"filesScanned\": ").append(result.filesScanned()).append(",\n");
        sb.append("        \"filesSkipped\": ").append(result.filesSkipped());
        if (result.filesScanned() == 0) {
            String reason = result.filesSkipped() > 0
                    ? "All files skipped by size limit (> 5 MiB), binary check, or ignore filter"
                    : "No scannable files found";
            sb.append(",\n        \"statusReason\": ").append(JsonWriter.quote(reason));
        }
        sb.append("\n      }\n");
        sb.append("    }\n");
        sb.append("  ]\n");
        sb.append("}\n");
        return sb.toString();
    }

    /**
     * Formats {@code .env} schema validation output as a readable terminal report.
     */
    public static String formatValidationTable(
            SchemaValidator.ValidationReport report,
            String envPath,
            String schemaPath,
            boolean strict,
            boolean useColor
    ) {
        StringBuilder sb = new StringBuilder();
        sb.append(Ansi.style("EnvShield Schema Validation", useColor, Ansi.BOLD, Ansi.CYAN))
                .append(strict ? Ansi.style(" [strict]", useColor, Ansi.MAGENTA) : "")
                .append('\n');
        sb.append(Ansi.style("  env:    ", useColor, Ansi.DIM)).append(envPath).append('\n');
        sb.append(Ansi.style("  schema: ", useColor, Ansi.DIM)).append(schemaPath).append("\n\n");

        if (report.issues().isEmpty()) {
            sb.append(Ansi.style("PASS", useColor, Ansi.BOLD, Ansi.GREEN))
                    .append(" All ").append(report.totalEnvKeys())
                    .append(" key(s) match the schema (").append(report.totalSchemaKeys()).append(" declared).\n");
            return sb.toString();
        }

        for (SchemaValidator.ValidationIssue issue : report.issues()) {
            String badge = issue.level() == SchemaValidator.Level.ERROR
                    ? Ansi.style("ERROR", useColor, Ansi.BOLD, Ansi.BRIGHT_RED)
                    : Ansi.style("WARN ", useColor, Ansi.BOLD, Ansi.YELLOW);
            sb.append("  ").append(badge)
                    .append("  ").append(padRight(issue.code(), 22))
                    .append("  ").append(Ansi.style("line " + issue.line(), useColor, Ansi.DIM))
                    .append("  ").append(issue.message())
                    .append('\n');
        }

        sb.append('\n');
        String verdict = report.isValid(strict)
                ? Ansi.style("PASS", useColor, Ansi.BOLD, Ansi.GREEN)
                : Ansi.style("FAIL", useColor, Ansi.BOLD, Ansi.BRIGHT_RED);
        sb.append(verdict).append(" - ")
                .append(report.errorCount()).append(" error(s), ")
                .append(report.warningCount()).append(" warning(s).\n");
        return sb.toString();
    }

    /**
     * Formats {@code .env} schema validation output as JSON.
     */
    public static String formatValidationJson(
            SchemaValidator.ValidationReport report,
            String envPath,
            String schemaPath,
            boolean strict
    ) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"envFile\": ").append(JsonWriter.quote(envPath)).append(",\n");
        sb.append("  \"schemaFile\": ").append(JsonWriter.quote(schemaPath)).append(",\n");
        sb.append("  \"strict\": ").append(strict).append(",\n");
        sb.append("  \"valid\": ").append(report.isValid(strict)).append(",\n");
        sb.append("  \"errors\": ").append(report.errorCount()).append(",\n");
        sb.append("  \"warnings\": ").append(report.warningCount()).append(",\n");
        sb.append("  \"issues\": [");
        List<SchemaValidator.ValidationIssue> issues = report.issues();
        if (!issues.isEmpty()) {
            sb.append('\n');
            for (int i = 0; i < issues.size(); i++) {
                SchemaValidator.ValidationIssue issue = issues.get(i);
                sb.append("    {\n");
                sb.append("      \"level\": ").append(JsonWriter.quote(issue.level().name())).append(",\n");
                sb.append("      \"code\": ").append(JsonWriter.quote(issue.code())).append(",\n");
                sb.append("      \"key\": ").append(JsonWriter.quote(issue.key())).append(",\n");
                sb.append("      \"line\": ").append(issue.line()).append(",\n");
                sb.append("      \"message\": ").append(JsonWriter.quote(issue.message())).append('\n');
                sb.append("    }");
                if (i + 1 < issues.size()) {
                    sb.append(',');
                }
                sb.append('\n');
            }
            sb.append("  ");
        }
        sb.append("]\n");
        sb.append("}\n");
        return sb.toString();
    }

    /**
     * Formats a comparison between two {@code .env} files with values masked by default.
     */
    public static String formatDiffTable(
            EnvDiff.DiffResult diff,
            String pathA,
            String pathB,
            boolean showValues,
            boolean useColor
    ) {
        StringBuilder sb = new StringBuilder();
        sb.append(Ansi.style("EnvShield Diff", useColor, Ansi.BOLD, Ansi.CYAN))
                .append(showValues ? Ansi.style(" [unmasked]", useColor, Ansi.YELLOW) : Ansi.style(" [masked]", useColor, Ansi.DIM))
                .append('\n');
        sb.append(Ansi.style("  A: ", useColor, Ansi.DIM)).append(pathA).append('\n');
        sb.append(Ansi.style("  B: ", useColor, Ansi.DIM)).append(pathB).append("\n\n");

        if (!diff.hasDifferences()) {
            sb.append(Ansi.style("IDENTICAL", useColor, Ansi.BOLD, Ansi.GREEN))
                    .append(" Both files define the same ")
                    .append(diff.identicalKeys().size()).append(" key(s) with identical values.\n");
            return sb.toString();
        }

        if (!diff.onlyInA().isEmpty()) {
            sb.append(Ansi.style("Only in A (" + diff.onlyInA().size() + "):", useColor, Ansi.BOLD, Ansi.RED)).append('\n');
            for (String key : diff.onlyInA()) {
                sb.append("  ").append(Ansi.style("-", useColor, Ansi.RED)).append(' ').append(key).append('\n');
            }
            sb.append('\n');
        }

        if (!diff.onlyInB().isEmpty()) {
            sb.append(Ansi.style("Only in B (" + diff.onlyInB().size() + "):", useColor, Ansi.BOLD, Ansi.GREEN)).append('\n');
            for (String key : diff.onlyInB()) {
                sb.append("  ").append(Ansi.style("+", useColor, Ansi.GREEN)).append(' ').append(key).append('\n');
            }
            sb.append('\n');
        }

        if (!diff.differentValues().isEmpty()) {
            sb.append(Ansi.style("Changed values (" + diff.differentValues().size() + "):", useColor, Ansi.BOLD, Ansi.YELLOW)).append('\n');
            for (EnvDiff.ValueChange change : diff.differentValues()) {
                String aDisplay = showValues ? change.valueA() : EnvDiff.maskValue(change.valueA());
                String bDisplay = showValues ? change.valueB() : EnvDiff.maskValue(change.valueB());
                sb.append("  ").append(Ansi.style("~", useColor, Ansi.YELLOW)).append(' ')
                        .append(change.key()).append(": ")
                        .append(Ansi.style(aDisplay, useColor, Ansi.RED))
                        .append(" -> ")
                        .append(Ansi.style(bDisplay, useColor, Ansi.GREEN))
                        .append('\n');
            }
            sb.append('\n');
        }

        sb.append(Ansi.style(
                String.format(Locale.ROOT, "Summary: +%d added, -%d removed, ~%d changed, =%d unchanged.",
                        diff.onlyInB().size(), diff.onlyInA().size(),
                        diff.differentValues().size(), diff.identicalKeys().size()),
                useColor, Ansi.DIM))
                .append('\n');
        return sb.toString();
    }

    /**
     * Formats {@code diff} output as JSON with values masked by default.
     */
    public static String formatDiffJson(
            EnvDiff.DiffResult diff,
            String pathA,
            String pathB,
            boolean showValues
    ) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\n");
        sb.append("  \"fileA\": ").append(JsonWriter.quote(pathA)).append(",\n");
        sb.append("  \"fileB\": ").append(JsonWriter.quote(pathB)).append(",\n");
        sb.append("  \"masked\": ").append(!showValues).append(",\n");
        sb.append("  \"hasDifferences\": ").append(diff.hasDifferences()).append(",\n");
        sb.append("  \"onlyInA\": ").append(formatStringArray(diff.onlyInA())).append(",\n");
        sb.append("  \"onlyInB\": ").append(formatStringArray(diff.onlyInB())).append(",\n");
        sb.append("  \"changed\": [");
        List<EnvDiff.ValueChange> changed = diff.differentValues();
        if (!changed.isEmpty()) {
            sb.append('\n');
            for (int i = 0; i < changed.size(); i++) {
                EnvDiff.ValueChange c = changed.get(i);
                String valA = showValues ? c.valueA() : EnvDiff.maskValue(c.valueA());
                String valB = showValues ? c.valueB() : EnvDiff.maskValue(c.valueB());
                sb.append("    { \"key\": ").append(JsonWriter.quote(c.key()))
                        .append(", \"valueA\": ").append(JsonWriter.quote(valA))
                        .append(", \"valueB\": ").append(JsonWriter.quote(valB)).append(" }");
                if (i + 1 < changed.size()) {
                    sb.append(',');
                }
                sb.append('\n');
            }
            sb.append("  ");
        }
        sb.append("],\n");
        sb.append("  \"identicalCount\": ").append(diff.identicalKeys().size()).append('\n');
        sb.append("}\n");
        return sb.toString();
    }

    private static String formatStringArray(List<String> items) {
        if (items.isEmpty()) {
            return "[]";
        }
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            sb.append(JsonWriter.quote(items.get(i)));
        }
        sb.append(']');
        return sb.toString();
    }

    private static String colorizeSeverity(String text, Severity severity, boolean useColor) {
        return switch (severity) {
            case CRITICAL -> Ansi.style(text, useColor, Ansi.BOLD, Ansi.BRIGHT_RED);
            case HIGH -> Ansi.style(text, useColor, Ansi.BOLD, Ansi.RED);
            case MEDIUM -> Ansi.style(text, useColor, Ansi.YELLOW);
            case LOW -> Ansi.style(text, useColor, Ansi.BLUE);
        };
    }

    private static String padRight(String text, int width) {
        if (text.length() >= width) {
            return text;
        }
        return text + " ".repeat(width - text.length());
    }

    private static String truncate(String value, int maxLen) {
        if (value.length() <= maxLen) {
            return value;
        }
        return value.substring(0, maxLen - 3) + "...";
    }

    private static String truncateLeft(String value, int maxLen) {
        if (value.length() <= maxLen) {
            return value;
        }
        return "..." + value.substring(value.length() - (maxLen - 3));
    }
}
