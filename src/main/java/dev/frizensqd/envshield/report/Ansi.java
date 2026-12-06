package dev.frizensqd.envshield.report;

import java.util.Map;

/**
 * Lightweight ANSI color helper respecting {@code NO_COLOR} and explicit CLI toggles.
 */
public final class Ansi {

    public static final String RESET = "\u001B[0m";
    public static final String BOLD = "\u001B[1m";
    public static final String DIM = "\u001B[2m";
    public static final String RED = "\u001B[31m";
    public static final String GREEN = "\u001B[32m";
    public static final String YELLOW = "\u001B[33m";
    public static final String BLUE = "\u001B[34m";
    public static final String MAGENTA = "\u001B[35m";
    public static final String CYAN = "\u001B[36m";
    public static final String BRIGHT_RED = "\u001B[91m";

    private Ansi() {
    }

    public static boolean shouldUseColor(boolean noColorFlag, Map<String, String> env) {
        if (noColorFlag) {
            return false;
        }
        if (env != null && env.containsKey("NO_COLOR")) {
            return false;
        }
        if (env != null && "dumb".equalsIgnoreCase(env.get("TERM"))) {
            return false;
        }
        return true;
    }

    public static String style(String text, boolean enabled, String... codes) {
        if (!enabled || codes == null || codes.length == 0) {
            return text;
        }
        StringBuilder sb = new StringBuilder();
        for (String code : codes) {
            sb.append(code);
        }
        sb.append(text).append(RESET);
        return sb.toString();
    }
}
