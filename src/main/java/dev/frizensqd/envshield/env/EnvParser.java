package dev.frizensqd.envshield.env;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Robust {@code .env} parser supporting comments, {@code export KEY=VAL},
 * single and double quotes, escape sequences, duplicate key detection,
 * and inline {@code #} schema annotations (e.g. {@code @type:port @required}).
 */
public final class EnvParser {

    private static final Pattern VALID_KEY = Pattern.compile("^[A-Za-z_][A-Za-z0-9_.-]*$");

    private EnvParser() {
    }

    public static EnvDocument parseFile(Path path) throws IOException {
        String content = Files.readString(path, StandardCharsets.UTF_8);
        return parseString(path.toString(), content);
    }

    public static EnvDocument parseString(String sourceName, String content) {
        List<EnvEntry> entries = new ArrayList<>();
        List<EnvDocument.DuplicateKey> duplicates = new ArrayList<>();
        List<EnvDocument.ParseIssue> issues = new ArrayList<>();
        Map<String, Integer> firstSeenLine = new HashMap<>();

        if (content == null || content.isEmpty()) {
            return new EnvDocument(sourceName, entries, duplicates, issues);
        }

        String normalized = content.charAt(0) == '\uFEFF' ? content.substring(1) : content;
        String[] lines = normalized.split("\\R", -1);

        for (int i = 0; i < lines.length; i++) {
            int lineNumber = i + 1;
            String rawLine = lines[i];
            String trimmed = rawLine.trim();

            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                continue;
            }

            boolean exported = false;
            String working = trimmed;
            if (working.startsWith("export") && working.length() > 6 && Character.isWhitespace(working.charAt(6))) {
                exported = true;
                working = working.substring(6).trim();
            }

            int eqIdx = working.indexOf('=');
            if (eqIdx <= 0) {
                issues.add(new EnvDocument.ParseIssue(
                        lineNumber, "Malformed entry (expected KEY=VALUE): " + trimmed));
                continue;
            }

            String key = working.substring(0, eqIdx).trim();
            if (!VALID_KEY.matcher(key).matches()) {
                issues.add(new EnvDocument.ParseIssue(
                        lineNumber, "Invalid environment variable name '" + key + "'"));
                continue;
            }

            String afterEq = working.substring(eqIdx + 1);
            ParsedValue parsed = parseValueAndComment(afterEq, lineNumber, issues);
            FieldSchema schema = FieldSchema.parseFromComment(parsed.comment);
            if (schema.parseError() != null) {
                issues.add(new EnvDocument.ParseIssue(
                        lineNumber, "Schema annotation error on '" + key + "': " + schema.parseError()));
            }

            Integer previousLine = firstSeenLine.putIfAbsent(key, lineNumber);
            if (previousLine != null) {
                duplicates.add(new EnvDocument.DuplicateKey(key, previousLine, lineNumber));
            }

            entries.add(new EnvEntry(
                    key,
                    parsed.value,
                    lineNumber,
                    exported,
                    parsed.quoteStyle,
                    parsed.comment,
                    schema
            ));
        }

        return new EnvDocument(sourceName, entries, duplicates, issues);
    }

    private static ParsedValue parseValueAndComment(
            String afterEq,
            int lineNumber,
            List<EnvDocument.ParseIssue> issues
    ) {
        if (afterEq.isEmpty()) {
            return new ParsedValue("", EnvEntry.QuoteStyle.NONE, "");
        }

        int firstNonWs = 0;
        while (firstNonWs < afterEq.length() && Character.isWhitespace(afterEq.charAt(firstNonWs))) {
            firstNonWs++;
        }
        if (firstNonWs >= afterEq.length()) {
            return new ParsedValue("", EnvEntry.QuoteStyle.NONE, "");
        }

        char firstChar = afterEq.charAt(firstNonWs);
        if (firstChar == '"') {
            return parseDoubleQuoted(afterEq.substring(firstNonWs + 1), lineNumber, issues);
        }
        if (firstChar == '\'') {
            return parseSingleQuoted(afterEq.substring(firstNonWs + 1), lineNumber, issues);
        }

        // Empty value immediately followed by an inline comment:
        // e.g. DATABASE_URL= # @type:url @required  or  DATABASE_URL=# @type:url
        if (firstChar == '#') {
            boolean precededBySpace = firstNonWs > 0;
            boolean commentMarker = afterEq.length() == firstNonWs + 1
                    || Character.isWhitespace(afterEq.charAt(firstNonWs + 1))
                    || afterEq.charAt(firstNonWs + 1) == '@';
            if (precededBySpace || commentMarker) {
                return new ParsedValue("", EnvEntry.QuoteStyle.NONE, afterEq.substring(firstNonWs + 1).trim());
            }
        }

        return parseUnquoted(afterEq.substring(firstNonWs));
    }

    private static ParsedValue parseDoubleQuoted(
            String rest,
            int lineNumber,
            List<EnvDocument.ParseIssue> issues
    ) {
        StringBuilder value = new StringBuilder();
        int len = rest.length();
        boolean closed = false;
        int idx = 0;

        while (idx < len) {
            char c = rest.charAt(idx);
            if (c == '\\' && idx + 1 < len) {
                char next = rest.charAt(idx + 1);
                switch (next) {
                    case 'n' -> value.append('\n');
                    case 'r' -> value.append('\r');
                    case 't' -> value.append('\t');
                    case '"' -> value.append('"');
                    case '\\' -> value.append('\\');
                    case '$' -> value.append('$');
                    case '\'' -> value.append('\'');
                    default -> value.append('\\').append(next);
                }
                idx += 2;
                continue;
            }
            if (c == '"') {
                closed = true;
                idx++;
                break;
            }
            value.append(c);
            idx++;
        }

        if (!closed) {
            issues.add(new EnvDocument.ParseIssue(lineNumber, "Unterminated double-quoted string"));
            return new ParsedValue(value.toString(), EnvEntry.QuoteStyle.DOUBLE, "");
        }

        String trailing = rest.substring(idx).trim();
        String comment = extractTrailingComment(trailing, lineNumber, issues);
        return new ParsedValue(value.toString(), EnvEntry.QuoteStyle.DOUBLE, comment);
    }

    private static ParsedValue parseSingleQuoted(
            String rest,
            int lineNumber,
            List<EnvDocument.ParseIssue> issues
    ) {
        int closeIdx = rest.indexOf('\'');
        if (closeIdx < 0) {
            issues.add(new EnvDocument.ParseIssue(lineNumber, "Unterminated single-quoted string"));
            return new ParsedValue(rest, EnvEntry.QuoteStyle.SINGLE, "");
        }
        String value = rest.substring(0, closeIdx);
        String trailing = rest.substring(closeIdx + 1).trim();
        String comment = extractTrailingComment(trailing, lineNumber, issues);
        return new ParsedValue(value, EnvEntry.QuoteStyle.SINGLE, comment);
    }

    private static ParsedValue parseUnquoted(String text) {
        StringBuilder value = new StringBuilder();
        String comment = "";
        int len = text.length();

        for (int i = 0; i < len; i++) {
            char c = text.charAt(i);
            if (c == '\\' && i + 1 < len && text.charAt(i + 1) == '#') {
                value.append('#');
                i++;
                continue;
            }
            if (c == '#' && i > 0 && Character.isWhitespace(text.charAt(i - 1))) {
                comment = text.substring(i + 1).trim();
                break;
            }
            value.append(c);
        }

        return new ParsedValue(value.toString().trim(), EnvEntry.QuoteStyle.NONE, comment);
    }

    private static String extractTrailingComment(
            String trailing,
            int lineNumber,
            List<EnvDocument.ParseIssue> issues
    ) {
        if (trailing.isEmpty()) {
            return "";
        }
        if (trailing.startsWith("#")) {
            return trailing.substring(1).trim();
        }
        issues.add(new EnvDocument.ParseIssue(
                lineNumber, "Unexpected trailing characters after quoted value: " + trailing));
        return "";
    }

    private record ParsedValue(String value, EnvEntry.QuoteStyle quoteStyle, String comment) {
    }
}
