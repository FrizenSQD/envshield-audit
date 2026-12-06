package dev.frizensqd.envshield;

import dev.frizensqd.envshield.env.EnvDiff;
import dev.frizensqd.envshield.env.EnvDocument;
import dev.frizensqd.envshield.env.EnvParser;
import dev.frizensqd.envshield.env.SchemaValidator;
import dev.frizensqd.envshield.report.Ansi;
import dev.frizensqd.envshield.report.ReportFormatter;
import dev.frizensqd.envshield.scanner.RepoScanner;
import dev.frizensqd.envshield.scanner.ScanResult;
import dev.frizensqd.envshield.scanner.Severity;
import dev.frizensqd.envshield.vault.EnvVault;
import dev.frizensqd.envshield.vault.VaultException;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Command-line entrypoint for {@code envshield-audit}.
 *
 * <p>Exit codes:
 * <ul>
 *   <li>{@code 0} — clean scan / valid schema / successful operation</li>
 *   <li>{@code 1} — findings detected (with {@code --fail-on-findings}), validation failure, or runtime/vault error</li>
 *   <li>{@code 2} — CLI usage error (invalid flags or missing arguments)</li>
 * </ul>
 */
public final class Main {

    public static final int EXIT_OK = 0;
    public static final int EXIT_FAILURE = 1;
    public static final int EXIT_USAGE = 2;

    public static final String PASSPHRASE_ENV_VAR = "ENVSHIELD_PASSPHRASE";

    private Main() {
    }

    public static void main(String[] args) {
        int exitCode = run(args, System.out, System.err, System.getenv());
        System.exit(exitCode);
    }

    public static int run(String[] args, PrintStream out, PrintStream err) {
        return run(args, out, err, System.getenv());
    }

    public static int run(String[] args, PrintStream out, PrintStream err, Map<String, String> env) {
        if (args == null || args.length == 0) {
            printHelp(err, Ansi.shouldUseColor(false, env));
            return EXIT_USAGE;
        }

        boolean globalNoColor = containsFlag(args, "--no-color");
        boolean useColor = Ansi.shouldUseColor(globalNoColor, env);

        String command = args[0];
        String[] subArgs = Arrays.copyOfRange(args, 1, args.length);

        try {
            return switch (command) {
                case "-h", "--help", "help" -> {
                    printHelp(out, useColor);
                    yield EXIT_OK;
                }
                case "-v", "--version", "version" -> {
                    out.println(Version.NAME + " " + Version.VERSION);
                    yield EXIT_OK;
                }
                case "scan" -> handleScan(subArgs, out, err, useColor);
                case "validate" -> handleValidate(subArgs, out, err, useColor);
                case "diff" -> handleDiff(subArgs, out, err, useColor);
                case "seal" -> handleSeal(subArgs, out, err, env, useColor);
                case "unseal" -> handleUnseal(subArgs, out, err, env, useColor);
                default -> {
                    printError(err, useColor, "Unknown command '" + command + "'. Run with --help for usage.");
                    yield EXIT_USAGE;
                }
            };
        } catch (UsageException e) {
            printError(err, useColor, e.getMessage());
            return EXIT_USAGE;
        } catch (VaultException | IOException e) {
            printError(err, useColor, e.getMessage());
            return EXIT_FAILURE;
        }
    }

    private static int handleScan(String[] args, PrintStream out, PrintStream err, boolean useColor)
            throws IOException, UsageException {
        String target = ".";
        boolean targetSet = false;
        String format = "table";
        Severity minSeverity = Severity.LOW;
        boolean failOnFindings = false;
        String outputFile = null;

        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if ("-h".equals(arg) || "--help".equals(arg)) {
                printHelp(out, useColor);
                return EXIT_OK;
            } else if ("--no-color".equals(arg)) {
                // handled globally
            } else if ("--fail-on-findings".equals(arg)) {
                failOnFindings = true;
            } else if ("--format".equals(arg) || "-f".equals(arg)) {
                format = nextOptionValue(args, ++i, arg).toLowerCase(Locale.ROOT);
            } else if (arg.startsWith("--format=")) {
                format = arg.substring("--format=".length()).toLowerCase(Locale.ROOT);
            } else if ("--min-severity".equals(arg)) {
                minSeverity = parseSeverityOption(nextOptionValue(args, ++i, arg));
            } else if (arg.startsWith("--min-severity=")) {
                minSeverity = parseSeverityOption(arg.substring("--min-severity=".length()));
            } else if ("--output".equals(arg) || "-o".equals(arg)) {
                outputFile = nextOptionValue(args, ++i, arg);
            } else if (arg.startsWith("--output=")) {
                outputFile = arg.substring("--output=".length());
            } else if (arg.startsWith("-")) {
                throw new UsageException("Unknown option for 'scan': " + arg);
            } else {
                if (targetSet) {
                    throw new UsageException("Unexpected extra positional argument for 'scan': " + arg);
                }
                target = arg;
                targetSet = true;
            }
        }

        if (!format.equals("table") && !format.equals("json") && !format.equals("sarif")) {
            throw new UsageException("Invalid --format '" + format + "'. Expected: table, json, or sarif.");
        }

        RepoScanner scanner = new RepoScanner();
        ScanResult result = scanner.scan(Path.of(target), minSeverity);

        String rendered = switch (format) {
            case "json" -> ReportFormatter.formatScanJson(result);
            case "sarif" -> ReportFormatter.formatScanSarif(result);
            default -> ReportFormatter.formatScanTable(result, useColor && outputFile == null);
        };

        if (outputFile != null) {
            Path outPath = Path.of(outputFile);
            Path parent = outPath.toAbsolutePath().getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            Files.writeString(outPath, rendered, StandardCharsets.UTF_8);
            err.println(Ansi.style("Report written to ", useColor, Ansi.DIM) + outPath
                    + " (" + result.findings().size() + " finding(s))");
        } else {
            out.print(rendered);
        }

        if (failOnFindings && !result.findings().isEmpty()) {
            return EXIT_FAILURE;
        }
        return EXIT_OK;
    }

    private static int handleValidate(String[] args, PrintStream out, PrintStream err, boolean useColor)
            throws IOException, UsageException {
        String envPath = null;
        String schemaPath = null;
        boolean strict = false;
        String format = "table";

        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if ("-h".equals(arg) || "--help".equals(arg)) {
                printHelp(out, useColor);
                return EXIT_OK;
            } else if ("--no-color".equals(arg)) {
                // handled globally
            } else if ("--strict".equals(arg)) {
                strict = true;
            } else if ("--env".equals(arg)) {
                envPath = nextOptionValue(args, ++i, arg);
            } else if (arg.startsWith("--env=")) {
                envPath = arg.substring("--env=".length());
            } else if ("--schema".equals(arg)) {
                schemaPath = nextOptionValue(args, ++i, arg);
            } else if (arg.startsWith("--schema=")) {
                schemaPath = arg.substring("--schema=".length());
            } else if ("--format".equals(arg) || "-f".equals(arg)) {
                format = nextOptionValue(args, ++i, arg).toLowerCase(Locale.ROOT);
            } else if (arg.startsWith("--format=")) {
                format = arg.substring("--format=".length()).toLowerCase(Locale.ROOT);
            } else {
                throw new UsageException("Unknown option or argument for 'validate': " + arg);
            }
        }

        if (envPath == null || envPath.isBlank()) {
            throw new UsageException("Missing required option '--env <path>' for 'validate'.");
        }
        if (schemaPath == null || schemaPath.isBlank()) {
            throw new UsageException("Missing required option '--schema <path>' for 'validate'.");
        }
        if (!format.equals("table") && !format.equals("json")) {
            throw new UsageException("Invalid --format '" + format + "' for 'validate'. Expected: table or json.");
        }

        Path envFile = Path.of(envPath);
        Path schemaFile = Path.of(schemaPath);
        if (!Files.isRegularFile(envFile)) {
            throw new IOException("Env file not found: " + envPath);
        }
        if (!Files.isRegularFile(schemaFile)) {
            throw new IOException("Schema file not found: " + schemaPath);
        }

        EnvDocument envDoc = EnvParser.parseFile(envFile);
        EnvDocument schemaDoc = EnvParser.parseFile(schemaFile);
        SchemaValidator validator = new SchemaValidator();
        SchemaValidator.ValidationReport report = validator.validate(envDoc, schemaDoc, strict);

        String rendered = "json".equals(format)
                ? ReportFormatter.formatValidationJson(report, envPath, schemaPath, strict)
                : ReportFormatter.formatValidationTable(report, envPath, schemaPath, strict, useColor);
        out.print(rendered);

        return report.isValid(strict) ? EXIT_OK : EXIT_FAILURE;
    }

    private static int handleDiff(String[] args, PrintStream out, PrintStream err, boolean useColor)
            throws IOException, UsageException {
        List<String> positional = new ArrayList<>();
        boolean showValues = false;
        boolean failOnDiff = false;
        String format = "table";

        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if ("-h".equals(arg) || "--help".equals(arg)) {
                printHelp(out, useColor);
                return EXIT_OK;
            } else if ("--no-color".equals(arg)) {
                // handled globally
            } else if ("--show-values".equals(arg)) {
                showValues = true;
            } else if ("--fail-on-diff".equals(arg)) {
                failOnDiff = true;
            } else if ("--format".equals(arg) || "-f".equals(arg)) {
                format = nextOptionValue(args, ++i, arg).toLowerCase(Locale.ROOT);
            } else if (arg.startsWith("--format=")) {
                format = arg.substring("--format=".length()).toLowerCase(Locale.ROOT);
            } else if (arg.startsWith("-")) {
                throw new UsageException("Unknown option for 'diff': " + arg);
            } else {
                positional.add(arg);
            }
        }

        if (positional.size() != 2) {
            throw new UsageException("Command 'diff' requires exactly two file paths: diff <envA> <envB>");
        }
        if (!format.equals("table") && !format.equals("json")) {
            throw new UsageException("Invalid --format '" + format + "' for 'diff'. Expected: table or json.");
        }

        Path pathA = Path.of(positional.get(0));
        Path pathB = Path.of(positional.get(1));
        if (!Files.isRegularFile(pathA)) {
            throw new IOException("File not found: " + pathA);
        }
        if (!Files.isRegularFile(pathB)) {
            throw new IOException("File not found: " + pathB);
        }

        EnvDocument docA = EnvParser.parseFile(pathA);
        EnvDocument docB = EnvParser.parseFile(pathB);
        EnvDiff.DiffResult diff = EnvDiff.compare(docA, docB);

        String rendered = "json".equals(format)
                ? ReportFormatter.formatDiffJson(diff, positional.get(0), positional.get(1), showValues)
                : ReportFormatter.formatDiffTable(diff, positional.get(0), positional.get(1), showValues, useColor);
        out.print(rendered);

        return (failOnDiff && diff.hasDifferences()) ? EXIT_FAILURE : EXIT_OK;
    }

    private static int handleSeal(
            String[] args,
            PrintStream out,
            PrintStream err,
            Map<String, String> env,
            boolean useColor
    ) throws IOException, VaultException, UsageException {
        VaultArgs parsed = parseVaultArgs("seal", args, env, out, useColor);
        if (parsed == null) {
            return EXIT_OK;
        }
        char[] passphrase = parsed.passphrase.toCharArray();
        try {
            EnvVault vault = new EnvVault();
            vault.sealFile(Path.of(parsed.inputPath), Path.of(parsed.outputPath), passphrase);
            long outSize = Files.size(Path.of(parsed.outputPath));
            out.println(Ansi.style("SEALED", useColor, Ansi.BOLD, Ansi.GREEN)
                    + " " + parsed.inputPath + " -> " + parsed.outputPath
                    + Ansi.style(" (" + outSize + " bytes, AES-256-GCM / PBKDF2-SHA256 "
                    + vault.iterations() + " iters)", useColor, Ansi.DIM));
            return EXIT_OK;
        } finally {
            Arrays.fill(passphrase, '\0');
        }
    }

    private static int handleUnseal(
            String[] args,
            PrintStream out,
            PrintStream err,
            Map<String, String> env,
            boolean useColor
    ) throws IOException, VaultException, UsageException {
        VaultArgs parsed = parseVaultArgs("unseal", args, env, out, useColor);
        if (parsed == null) {
            return EXIT_OK;
        }
        char[] passphrase = parsed.passphrase.toCharArray();
        try {
            EnvVault vault = new EnvVault();
            vault.unsealFile(Path.of(parsed.inputPath), Path.of(parsed.outputPath), passphrase);
            long outSize = Files.size(Path.of(parsed.outputPath));
            out.println(Ansi.style("UNSEALED", useColor, Ansi.BOLD, Ansi.GREEN)
                    + " " + parsed.inputPath + " -> " + parsed.outputPath
                    + Ansi.style(" (" + outSize + " bytes, GCM tag verified)", useColor, Ansi.DIM));
            return EXIT_OK;
        } finally {
            Arrays.fill(passphrase, '\0');
        }
    }

    private static VaultArgs parseVaultArgs(
            String command,
            String[] args,
            Map<String, String> env,
            PrintStream out,
            boolean useColor
    ) throws UsageException {
        List<String> positional = new ArrayList<>();
        String passphrase = null;

        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if ("-h".equals(arg) || "--help".equals(arg)) {
                printHelp(out, useColor);
                return null;
            } else if ("--no-color".equals(arg)) {
                // handled globally
            } else if ("--passphrase".equals(arg) || "-p".equals(arg)) {
                passphrase = nextOptionValue(args, ++i, arg);
            } else if (arg.startsWith("--passphrase=")) {
                passphrase = arg.substring("--passphrase=".length());
            } else if (arg.startsWith("-")) {
                throw new UsageException("Unknown option for '" + command + "': " + arg);
            } else {
                positional.add(arg);
            }
        }

        if (positional.size() != 2) {
            String hint = "seal".equals(command)
                    ? "seal <input.env> <output.env.vault> --passphrase <pass>"
                    : "unseal <input.env.vault> <output.env> --passphrase <pass>";
            throw new UsageException("Command '" + command + "' requires two paths: " + hint);
        }

        if (passphrase == null || passphrase.isEmpty()) {
            passphrase = env != null ? env.get(PASSPHRASE_ENV_VAR) : null;
        }
        if (passphrase == null || passphrase.isEmpty()) {
            throw new UsageException(
                    "Passphrase is required. Pass --passphrase <pass> or set " + PASSPHRASE_ENV_VAR + ".");
        }

        return new VaultArgs(positional.get(0), positional.get(1), passphrase);
    }

    private static Severity parseSeverityOption(String raw) throws UsageException {
        try {
            return Severity.parse(raw);
        } catch (IllegalArgumentException e) {
            throw new UsageException(e.getMessage());
        }
    }

    private static String nextOptionValue(String[] args, int index, String optionName) throws UsageException {
        if (index >= args.length) {
            throw new UsageException("Option '" + optionName + "' requires a value.");
        }
        return args[index];
    }

    private static boolean containsFlag(String[] args, String flag) {
        for (String arg : args) {
            if (flag.equals(arg)) {
                return true;
            }
        }
        return false;
    }

    private static void printError(PrintStream err, boolean useColor, String message) {
        err.println(Ansi.style("Error: ", useColor, Ansi.BOLD, Ansi.BRIGHT_RED) + message);
    }

    private static void printHelp(PrintStream out, boolean useColor) {
        out.println(Ansi.style(Version.NAME + " v" + Version.VERSION, useColor, Ansi.BOLD, Ansi.CYAN)
                + " - " + Version.DESCRIPTION);
        out.println();
        out.println(Ansi.style("USAGE:", useColor, Ansi.BOLD));
        out.println("  envshield-audit <command> [options]");
        out.println();
        out.println(Ansi.style("COMMANDS:", useColor, Ansi.BOLD));
        out.println("  scan [path]                                  Scan files/directories for leaked secrets");
        out.println("    --format <table|json|sarif>                Output format (default: table)");
        out.println("    --min-severity <low|medium|high|critical>  Minimum severity to report (default: low)");
        out.println("    --fail-on-findings                         Exit with code 1 when findings are detected");
        out.println("    --output, -o <file>                        Write formatted report to a file");
        out.println();
        out.println("  validate --env <file> --schema <file>        Validate .env against .env.example schema");
        out.println("    --strict                                   Treat warnings and undocumented keys as errors");
        out.println("    --format <table|json>                      Output format (default: table)");
        out.println();
        out.println("  diff <envA> <envB>                           Compare keys across two .env files (masked)");
        out.println("    --show-values                              Display unmasked values");
        out.println("    --fail-on-diff                             Exit with code 1 if any differences exist");
        out.println("    --format <table|json>                      Output format (default: table)");
        out.println();
        out.println("  seal <input.env> <output.env.vault>          Encrypt .env into AES-256-GCM .env.vault");
        out.println("    --passphrase, -p <pass>                    Passphrase (or set ENVSHIELD_PASSPHRASE)");
        out.println();
        out.println("  unseal <input.env.vault> <output.env>        Authenticate and decrypt .env.vault");
        out.println("    --passphrase, -p <pass>                    Passphrase (or set ENVSHIELD_PASSPHRASE)");
        out.println();
        out.println(Ansi.style("GLOBAL OPTIONS:", useColor, Ansi.BOLD));
        out.println("  --no-color                                   Disable ANSI color output");
        out.println("  --version, -v                                Print version information");
        out.println("  --help, -h                                   Show this help message");
        out.println();
        out.println(Ansi.style("EXIT CODES:", useColor, Ansi.BOLD));
        out.println("  0  Clean / valid / success");
        out.println("  1  Findings detected (--fail-on-findings), validation error, or vault/I/O error");
        out.println("  2  CLI usage error");
    }

    private record VaultArgs(String inputPath, String outputPath, String passphrase) {
    }

    private static final class UsageException extends Exception {
        private static final long serialVersionUID = 1L;

        UsageException(String message) {
            super(message);
        }
    }
}
