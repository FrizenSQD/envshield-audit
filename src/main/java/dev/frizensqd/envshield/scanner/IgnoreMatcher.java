package dev.frizensqd.envshield.scanner;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Gitignore-style path matcher backed by {@code .envshieldignore}.
 */
public final class IgnoreMatcher {

    private final List<IgnoreRule> rules;

    private IgnoreMatcher(List<IgnoreRule> rules) {
        this.rules = List.copyOf(rules);
    }

    public static IgnoreMatcher empty() {
        return new IgnoreMatcher(List.of());
    }

    public static IgnoreMatcher loadFromDirectory(Path rootDir) throws IOException {
        Path ignoreFile = rootDir.resolve(".envshieldignore");
        if (!Files.isRegularFile(ignoreFile)) {
            return empty();
        }
        return parse(Files.readAllLines(ignoreFile, StandardCharsets.UTF_8));
    }

    public static IgnoreMatcher parse(List<String> lines) {
        List<IgnoreRule> parsed = new ArrayList<>();
        for (String raw : lines) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            boolean negated = false;
            if (line.startsWith("!")) {
                negated = true;
                line = line.substring(1).trim();
                if (line.isEmpty()) {
                    continue;
                }
            }
            boolean directoryOnly = line.endsWith("/");
            if (directoryOnly) {
                line = line.substring(0, line.length() - 1);
            }
            boolean anchored = line.startsWith("/");
            if (anchored) {
                line = line.substring(1);
            }
            if (line.isEmpty()) {
                continue;
            }
            boolean hasSlash = line.contains("/");
            Pattern compiled = globToRegex(line, anchored || hasSlash);
            parsed.add(new IgnoreRule(compiled, directoryOnly, negated, hasSlash || anchored));
        }
        return new IgnoreMatcher(parsed);
    }

    /**
     * Evaluates whether {@code relativeUnixPath} (forward-slash separated) should be ignored.
     */
    public boolean isIgnored(String relativeUnixPath, boolean isDirectory) {
        if (rules.isEmpty() || relativeUnixPath == null || relativeUnixPath.isEmpty()) {
            return false;
        }
        String normalized = relativeUnixPath.replace('\\', '/');
        while (normalized.startsWith("/")) {
            normalized = normalized.substring(1);
        }
        String fileName = normalized.contains("/")
                ? normalized.substring(normalized.lastIndexOf('/') + 1)
                : normalized;

        boolean ignored = false;
        for (IgnoreRule rule : rules) {
            if (rule.directoryOnly) {
                if (isDirectory && matchesRule(rule, normalized, fileName)) {
                    ignored = !rule.negated;
                } else if (!isDirectory && matchesAnyParentDirectory(rule, normalized)) {
                    ignored = !rule.negated;
                }
                continue;
            }
            if (matchesRule(rule, normalized, fileName)) {
                ignored = !rule.negated;
            }
        }
        return ignored;
    }

    private static boolean matchesRule(IgnoreRule rule, String normalizedPath, String fileName) {
        String target = rule.matchFullPath ? normalizedPath : fileName;
        return rule.pattern.matcher(target).matches()
                || (rule.matchFullPath && rule.pattern.matcher(normalizedPath).matches());
    }

    private static boolean matchesAnyParentDirectory(IgnoreRule rule, String normalizedPath) {
        int slashIdx = normalizedPath.indexOf('/');
        while (slashIdx > 0) {
            String parentPath = normalizedPath.substring(0, slashIdx);
            int lastSlash = parentPath.lastIndexOf('/');
            String parentName = lastSlash >= 0 ? parentPath.substring(lastSlash + 1) : parentPath;
            if (matchesRule(rule, parentPath, parentName)) {
                return true;
            }
            slashIdx = normalizedPath.indexOf('/', slashIdx + 1);
        }
        return false;
    }

    private static Pattern globToRegex(String glob, boolean fullPath) {
        StringBuilder sb = new StringBuilder();
        sb.append('^');
        int len = glob.length();
        for (int i = 0; i < len; i++) {
            char c = glob.charAt(i);
            if (c == '*') {
                if (i + 1 < len && glob.charAt(i + 1) == '*') {
                    i++;
                    if (i + 1 < len && glob.charAt(i + 1) == '/') {
                        i++;
                        sb.append("(?:.*/)?");
                    } else {
                        sb.append(".*");
                    }
                } else {
                    sb.append(fullPath ? "[^/]*" : ".*");
                }
            } else if (c == '?') {
                sb.append("[^/]");
            } else if ("\\.[]{}()+-^$|".indexOf(c) >= 0) {
                sb.append('\\').append(c);
            } else {
                sb.append(c);
            }
        }
        sb.append('$');
        return Pattern.compile(sb.toString());
    }

    private record IgnoreRule(Pattern pattern, boolean directoryOnly, boolean negated, boolean matchFullPath) {
    }
}
