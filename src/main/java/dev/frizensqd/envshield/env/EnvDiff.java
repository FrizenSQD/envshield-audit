package dev.frizensqd.envshield.env;

import dev.frizensqd.envshield.scanner.EntropyAnalyzer;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Compares keys and values across two {@link EnvDocument} instances with value masking by default.
 */
public final class EnvDiff {

    public record ValueChange(String key, String valueA, String valueB) {
    }

    public record DiffResult(
            List<String> onlyInA,
            List<String> onlyInB,
            List<ValueChange> differentValues,
            List<String> identicalKeys
    ) {
        public DiffResult {
            onlyInA = List.copyOf(onlyInA);
            onlyInB = List.copyOf(onlyInB);
            differentValues = List.copyOf(differentValues);
            identicalKeys = List.copyOf(identicalKeys);
        }

        public boolean hasDifferences() {
            return !onlyInA.isEmpty() || !onlyInB.isEmpty() || !differentValues.isEmpty();
        }
    }

    private EnvDiff() {
    }

    public static DiffResult compare(EnvDocument docA, EnvDocument docB) {
        Objects.requireNonNull(docA, "docA");
        Objects.requireNonNull(docB, "docB");

        Set<String> allKeys = new LinkedHashSet<>();
        allKeys.addAll(docA.entriesByKey().keySet());
        allKeys.addAll(docB.entriesByKey().keySet());

        List<String> onlyInA = new ArrayList<>();
        List<String> onlyInB = new ArrayList<>();
        List<ValueChange> differentValues = new ArrayList<>();
        List<String> identicalKeys = new ArrayList<>();

        for (String key : allKeys) {
            EnvEntry a = docA.get(key);
            EnvEntry b = docB.get(key);
            if (a != null && b == null) {
                onlyInA.add(key);
            } else if (a == null && b != null) {
                onlyInB.add(key);
            } else if (a != null && b != null) {
                if (Objects.equals(a.value(), b.value())) {
                    identicalKeys.add(key);
                } else {
                    differentValues.add(new ValueChange(key, a.value(), b.value()));
                }
            }
        }

        return new DiffResult(onlyInA, onlyInB, differentValues, identicalKeys);
    }

    /**
     * Masks an environment value safely for display in diff output.
     */
    public static String maskValue(String value) {
        if (value == null || value.isEmpty()) {
            return "<empty>";
        }
        return EntropyAnalyzer.maskSecret(value);
    }
}
