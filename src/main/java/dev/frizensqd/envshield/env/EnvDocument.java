package dev.frizensqd.envshield.env;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Complete parsed representation of a {@code .env} file including duplicate key metadata
 * and any syntax diagnostics encountered during parsing.
 */
public final class EnvDocument {

    public record DuplicateKey(String key, int firstLine, int duplicateLine) {
    }

    public record ParseIssue(int line, String message) {
    }

    private final String sourceName;
    private final List<EnvEntry> entries;
    private final Map<String, EnvEntry> entriesByKey;
    private final List<DuplicateKey> duplicates;
    private final List<ParseIssue> parseIssues;

    public EnvDocument(
            String sourceName,
            List<EnvEntry> entries,
            List<DuplicateKey> duplicates,
            List<ParseIssue> parseIssues
    ) {
        this.sourceName = Objects.requireNonNull(sourceName, "sourceName");
        this.entries = List.copyOf(entries);
        this.duplicates = List.copyOf(duplicates);
        this.parseIssues = List.copyOf(parseIssues);

        Map<String, EnvEntry> map = new LinkedHashMap<>();
        for (EnvEntry entry : this.entries) {
            map.put(entry.key(), entry);
        }
        this.entriesByKey = Collections.unmodifiableMap(map);
    }

    public String sourceName() {
        return sourceName;
    }

    public List<EnvEntry> entries() {
        return entries;
    }

    public Map<String, EnvEntry> entriesByKey() {
        return entriesByKey;
    }

    public EnvEntry get(String key) {
        return entriesByKey.get(key);
    }

    public boolean containsKey(String key) {
        return entriesByKey.containsKey(key);
    }

    public List<DuplicateKey> duplicates() {
        return duplicates;
    }

    public List<ParseIssue> parseIssues() {
        return parseIssues;
    }
}
