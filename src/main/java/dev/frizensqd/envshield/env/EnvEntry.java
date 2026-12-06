package dev.frizensqd.envshield.env;

import java.util.Objects;

/**
 * Single parsed key-value entry from a {@code .env} or {@code .env.example} file.
 */
public record EnvEntry(
        String key,
        String value,
        int line,
        boolean exported,
        QuoteStyle quoteStyle,
        String inlineComment,
        FieldSchema schema
) {
    public enum QuoteStyle {
        NONE,
        SINGLE,
        DOUBLE
    }

    public EnvEntry {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(value, "value");
        Objects.requireNonNull(quoteStyle, "quoteStyle");
        Objects.requireNonNull(inlineComment, "inlineComment");
        Objects.requireNonNull(schema, "schema");
        if (line < 1) {
            throw new IllegalArgumentException("line must be >= 1");
        }
    }

    public boolean isEmptyValue() {
        return value.isEmpty();
    }
}
