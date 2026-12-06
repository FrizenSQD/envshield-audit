package dev.frizensqd.envshield.env;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Validates a concrete {@code .env} document against a {@code .env.example} schema,
 * checking required keys, extra undocumented keys, empty values, duplicates, and
 * typed annotations ({@code port}, {@code int}, {@code bool}, {@code url},
 * {@code email}, {@code uuid}, {@code enum(a,b,c)}).
 */
public final class SchemaValidator {

    private static final Set<String> BOOLEAN_LITERALS = Set.of(
            "true", "false", "1", "0", "yes", "no", "on", "off");

    private static final Pattern EMAIL_PATTERN = Pattern.compile(
            "^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,63}$");

    private static final Pattern UUID_PATTERN = Pattern.compile(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");

    public enum Level {
        ERROR,
        WARNING
    }

    public record ValidationIssue(
            Level level,
            String code,
            String key,
            int line,
            String message
    ) {
        public ValidationIssue {
            Objects.requireNonNull(level, "level");
            Objects.requireNonNull(code, "code");
            Objects.requireNonNull(key, "key");
            Objects.requireNonNull(message, "message");
        }
    }

    public record ValidationReport(
            int totalSchemaKeys,
            int totalEnvKeys,
            List<ValidationIssue> issues
    ) {
        public ValidationReport {
            issues = List.copyOf(issues);
        }

        public long errorCount() {
            return issues.stream().filter(i -> i.level() == Level.ERROR).count();
        }

        public long warningCount() {
            return issues.stream().filter(i -> i.level() == Level.WARNING).count();
        }

        public boolean isValid(boolean strict) {
            return strict ? issues.isEmpty() : errorCount() == 0;
        }
    }

    public ValidationReport validate(EnvDocument envDoc, EnvDocument schemaDoc, boolean strict) {
        Objects.requireNonNull(envDoc, "envDoc");
        Objects.requireNonNull(schemaDoc, "schemaDoc");

        List<ValidationIssue> issues = new ArrayList<>();

        for (EnvDocument.ParseIssue issue : schemaDoc.parseIssues()) {
            issues.add(new ValidationIssue(
                    Level.ERROR,
                    "SCHEMA_PARSE_ERROR",
                    "<schema>",
                    issue.line(),
                    "Schema file error: " + issue.message()
            ));
        }

        for (EnvDocument.ParseIssue issue : envDoc.parseIssues()) {
            issues.add(new ValidationIssue(
                    Level.ERROR,
                    "ENV_PARSE_ERROR",
                    "<env>",
                    issue.line(),
                    issue.message()
            ));
        }

        for (EnvDocument.DuplicateKey dup : envDoc.duplicates()) {
            issues.add(new ValidationIssue(
                    Level.ERROR,
                    "DUPLICATE_KEY",
                    dup.key(),
                    dup.duplicateLine(),
                    "Duplicate key '" + dup.key() + "' (first defined on line " + dup.firstLine() + ")"
            ));
        }

        for (EnvDocument.DuplicateKey dup : schemaDoc.duplicates()) {
            issues.add(new ValidationIssue(
                    strict ? Level.ERROR : Level.WARNING,
                    "SCHEMA_DUPLICATE_KEY",
                    dup.key(),
                    dup.duplicateLine(),
                    "Duplicate key '" + dup.key() + "' in schema (first defined on line " + dup.firstLine() + ")"
            ));
        }

        for (EnvEntry schemaEntry : schemaDoc.entriesByKey().values()) {
            String key = schemaEntry.key();
            FieldSchema fieldSchema = schemaEntry.schema();
            EnvEntry actual = envDoc.get(key);

            if (actual == null) {
                if (fieldSchema.required()) {
                    issues.add(new ValidationIssue(
                            Level.ERROR,
                            "MISSING_REQUIRED_KEY",
                            key,
                            schemaEntry.line(),
                            "Missing required key '" + key + "' (defined on schema line " + schemaEntry.line() + ")"
                    ));
                } else if (!fieldSchema.optional()) {
                    issues.add(new ValidationIssue(
                            strict ? Level.ERROR : Level.WARNING,
                            "MISSING_KEY",
                            key,
                            schemaEntry.line(),
                            "Key '" + key + "' is defined in schema but missing from .env"
                    ));
                }
                continue;
            }

            if (actual.isEmptyValue()) {
                if (fieldSchema.required()) {
                    issues.add(new ValidationIssue(
                            Level.ERROR,
                            "EMPTY_REQUIRED_VALUE",
                            key,
                            actual.line(),
                            "Required key '" + key + "' must not be empty"
                    ));
                } else if (!fieldSchema.optional()) {
                    issues.add(new ValidationIssue(
                            strict ? Level.ERROR : Level.WARNING,
                            "EMPTY_VALUE",
                            key,
                            actual.line(),
                            "Key '" + key + "' has an empty value"
                    ));
                }
                continue;
            }

            if (fieldSchema.hasExplicitType() && fieldSchema.parseError() == null) {
                String typeError = validateTypedValue(actual.value(), fieldSchema);
                if (typeError != null) {
                    issues.add(new ValidationIssue(
                            Level.ERROR,
                            "TYPE_MISMATCH",
                            key,
                            actual.line(),
                            "Invalid value for '" + key + "' (expected " + fieldSchema.describeType() + "): " + typeError
                    ));
                }
            }
        }

        for (EnvEntry envEntry : envDoc.entriesByKey().values()) {
            if (!schemaDoc.containsKey(envEntry.key())) {
                issues.add(new ValidationIssue(
                        strict ? Level.ERROR : Level.WARNING,
                        "EXTRA_UNDOCUMENTED_KEY",
                        envEntry.key(),
                        envEntry.line(),
                        "Undocumented key '" + envEntry.key() + "' is not declared in schema"
                ));
            }
        }

        return new ValidationReport(
                schemaDoc.entriesByKey().size(),
                envDoc.entriesByKey().size(),
                issues
        );
    }

    /**
     * Validates a single non-empty value against the declared {@link FieldSchema}.
     * Returns {@code null} when valid, or an error explanation when invalid.
     */
    public static String validateTypedValue(String value, FieldSchema schema) {
        return switch (schema.type()) {
            case STRING -> null;
            case PORT -> validatePort(value);
            case INT -> validateInt(value);
            case BOOL -> validateBool(value);
            case URL -> validateUrl(value);
            case EMAIL -> validateEmail(value);
            case UUID -> validateUuid(value);
            case ENUM -> validateEnum(value, schema.enumValues());
        };
    }

    private static String validatePort(String value) {
        try {
            int port = Integer.parseInt(value.trim());
            if (port < 1 || port > 65535) {
                return "port " + port + " is outside valid TCP/UDP range 1..65535";
            }
            return null;
        } catch (NumberFormatException e) {
            return "'" + value + "' is not a valid integer port";
        }
    }

    private static String validateInt(String value) {
        try {
            Long.parseLong(value.trim());
            return null;
        } catch (NumberFormatException e) {
            return "'" + value + "' is not a valid integer";
        }
    }

    private static String validateBool(String value) {
        String normalized = value.trim().toLowerCase(Locale.ROOT);
        if (BOOLEAN_LITERALS.contains(normalized)) {
            return null;
        }
        return "'" + value + "' is not a valid boolean (accepted: true/false, 1/0, yes/no, on/off)";
    }

    private static String validateUrl(String value) {
        String trimmed = value.trim();
        try {
            URI uri = new URI(trimmed);
            String scheme = uri.getScheme();
            if (scheme == null || scheme.isBlank()) {
                return "missing URL scheme (e.g. https:// or postgresql://)";
            }
            String authority = uri.getRawAuthority();
            if (authority == null || authority.isBlank()) {
                return "missing host/authority component";
            }
            if (!trimmed.contains("://")) {
                return "expected hierarchical URL with '://'";
            }
            return null;
        } catch (URISyntaxException e) {
            return "malformed URI syntax (" + e.getReason() + ")";
        }
    }

    private static String validateEmail(String value) {
        if (EMAIL_PATTERN.matcher(value.trim()).matches()) {
            return null;
        }
        return "'" + value + "' is not a valid email address";
    }

    private static String validateUuid(String value) {
        if (UUID_PATTERN.matcher(value.trim()).matches()) {
            return null;
        }
        return "'" + value + "' is not a canonical UUID (8-4-4-4-12 hex)";
    }

    private static String validateEnum(String value, List<String> allowed) {
        if (allowed.contains(value)) {
            return null;
        }
        return "'" + value + "' is not in allowed set [" + String.join(", ", allowed) + "]";
    }
}
