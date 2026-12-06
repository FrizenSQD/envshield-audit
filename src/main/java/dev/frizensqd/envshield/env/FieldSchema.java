package dev.frizensqd.envshield.env;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Schema metadata parsed from inline {@code .env} comments such as
 * {@code # @type:port @required} or {@code # @type:enum(dev,staging,prod)}.
 */
public record FieldSchema(
        FieldType type,
        boolean required,
        boolean optional,
        boolean secret,
        List<String> enumValues,
        String rawTypeSpec,
        String parseError
) {
    public enum FieldType {
        STRING("string"),
        PORT("port"),
        INT("int"),
        BOOL("bool"),
        URL("url"),
        EMAIL("email"),
        UUID("uuid"),
        ENUM("enum");

        private final String label;

        FieldType(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    private static final Pattern TYPE_ANNOTATION = Pattern.compile(
            "(?i)@type[:=](enum\\([^)]*\\)|[A-Za-z0-9_-]+)");
    private static final Pattern REQUIRED_ANNOTATION = Pattern.compile("(?i)(?:^|\\s)@required(?:\\b|$)");
    private static final Pattern OPTIONAL_ANNOTATION = Pattern.compile("(?i)(?:^|\\s)@optional(?:\\b|$)");
    private static final Pattern SECRET_ANNOTATION = Pattern.compile("(?i)(?:^|\\s)@secret(?:\\b|$)");

    public static final FieldSchema NONE = new FieldSchema(
            FieldType.STRING, false, false, false, List.of(), null, null);

    public FieldSchema {
        Objects.requireNonNull(type, "type");
        enumValues = List.copyOf(enumValues);
    }

    public boolean hasExplicitType() {
        return rawTypeSpec != null && !rawTypeSpec.isBlank();
    }

    public boolean hasAnnotations() {
        return hasExplicitType() || required || optional || secret;
    }

    public String describeType() {
        if (type == FieldType.ENUM) {
            return "enum(" + String.join(",", enumValues) + ")";
        }
        return type.label();
    }

    /**
     * Parses inline comment annotations into a {@link FieldSchema}.
     */
    public static FieldSchema parseFromComment(String comment) {
        if (comment == null || comment.isBlank() || !comment.contains("@")) {
            return NONE;
        }

        boolean required = REQUIRED_ANNOTATION.matcher(comment).find();
        boolean optional = OPTIONAL_ANNOTATION.matcher(comment).find();
        boolean secret = SECRET_ANNOTATION.matcher(comment).find();

        FieldType type = FieldType.STRING;
        List<String> enumValues = List.of();
        String rawTypeSpec = null;
        String parseError = null;

        Matcher typeMatcher = TYPE_ANNOTATION.matcher(comment);
        if (typeMatcher.find()) {
            rawTypeSpec = typeMatcher.group(1).trim();
            String lower = rawTypeSpec.toLowerCase(Locale.ROOT);
            if (lower.startsWith("enum(") && rawTypeSpec.endsWith(")")) {
                type = FieldType.ENUM;
                String inner = rawTypeSpec.substring(5, rawTypeSpec.length() - 1);
                List<String> parsed = new ArrayList<>();
                for (String token : inner.split(",")) {
                    String trimmed = token.trim();
                    if (!trimmed.isEmpty()) {
                        parsed.add(trimmed);
                    }
                }
                if (parsed.isEmpty()) {
                    parseError = "Empty enum specification '" + rawTypeSpec + "'";
                } else {
                    enumValues = List.copyOf(parsed);
                }
            } else {
                switch (lower) {
                    case "string", "str" -> type = FieldType.STRING;
                    case "port" -> type = FieldType.PORT;
                    case "int", "integer" -> type = FieldType.INT;
                    case "bool", "boolean" -> type = FieldType.BOOL;
                    case "url", "uri" -> type = FieldType.URL;
                    case "email" -> type = FieldType.EMAIL;
                    case "uuid" -> type = FieldType.UUID;
                    default -> parseError = "Unsupported @type specification '" + rawTypeSpec
                            + "'. Expected one of: string, port, int, bool, url, email, uuid, enum(...)";
                }
            }
        }

        if (required && optional && parseError == null) {
            parseError = "Conflicting annotations: both @required and @optional are specified";
        }

        return new FieldSchema(type, required, optional, secret, enumValues, rawTypeSpec, parseError);
    }
}
