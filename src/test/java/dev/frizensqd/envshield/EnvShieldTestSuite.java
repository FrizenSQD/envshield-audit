package dev.frizensqd.envshield;

import dev.frizensqd.envshield.env.EnvDiff;
import dev.frizensqd.envshield.env.EnvDocument;
import dev.frizensqd.envshield.env.EnvEntry;
import dev.frizensqd.envshield.env.EnvParser;
import dev.frizensqd.envshield.env.FieldSchema;
import dev.frizensqd.envshield.env.SchemaValidator;
import dev.frizensqd.envshield.report.ReportFormatter;
import dev.frizensqd.envshield.scanner.EntropyAnalyzer;
import dev.frizensqd.envshield.scanner.Finding;
import dev.frizensqd.envshield.scanner.IgnoreMatcher;
import dev.frizensqd.envshield.scanner.RepoScanner;
import dev.frizensqd.envshield.scanner.ScanResult;
import dev.frizensqd.envshield.scanner.SecretDetector;
import dev.frizensqd.envshield.scanner.Severity;
import dev.frizensqd.envshield.vault.EnvVault;
import dev.frizensqd.envshield.vault.VaultException;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

/**
 * Zero-dependency automated unit and integration test suite for {@code envshield-audit}.
 * Synthetic secret tokens are assembled dynamically at runtime so source files never contain
 * raw secret literals.
 */
public final class EnvShieldTestSuite {

    @FunctionalInterface
    private interface TestCase {
        void execute() throws Exception;
    }

    private record NamedTest(String name, TestCase test) {
    }

    public static void main(String[] args) {
        List<NamedTest> tests = List.of(
                new NamedTest("testSecretRuleCatalogCount", EnvShieldTestSuite::testSecretRuleCatalogCount),
                new NamedTest("testDetectOpenAiAndAnthropicKeys", EnvShieldTestSuite::testDetectOpenAiAndAnthropicKeys),
                new NamedTest("testDetectGitHubTokens", EnvShieldTestSuite::testDetectGitHubTokens),
                new NamedTest("testDetectAwsAndGcpCredentials", EnvShieldTestSuite::testDetectAwsAndGcpCredentials),
                new NamedTest("testDetectStripeLiveAndTestKeys", EnvShieldTestSuite::testDetectStripeLiveAndTestKeys),
                new NamedTest("testDetectSlackDiscordTelegramTokens", EnvShieldTestSuite::testDetectSlackDiscordTelegramTokens),
                new NamedTest("testDetectJwtPemAndDbUri", EnvShieldTestSuite::testDetectJwtPemAndDbUri),
                new NamedTest("testDetectPackageRegistryAndAiTokens", EnvShieldTestSuite::testDetectPackageRegistryAndAiTokens),
                new NamedTest("testShannonEntropyCalculation", EnvShieldTestSuite::testShannonEntropyCalculation),
                new NamedTest("testGenericHighEntropyAssignment", EnvShieldTestSuite::testGenericHighEntropyAssignment),
                new NamedTest("testPlaceholderAllowlistAndInlineSuppression", EnvShieldTestSuite::testPlaceholderAllowlistAndInlineSuppression),
                new NamedTest("testSecretMasking", EnvShieldTestSuite::testSecretMasking),
                new NamedTest("testRepoScannerSkipsExcludedDirsAndBinaries", EnvShieldTestSuite::testRepoScannerSkipsExcludedDirsAndBinaries),
                new NamedTest("testRepoScannerHonorsEnvShieldIgnore", EnvShieldTestSuite::testRepoScannerHonorsEnvShieldIgnore),
                new NamedTest("testRepoScannerMinSeverityFiltering", EnvShieldTestSuite::testRepoScannerMinSeverityFiltering),
                new NamedTest("testZeroScannedFilesReportsNoFilesScanned", EnvShieldTestSuite::testZeroScannedFilesReportsNoFilesScanned),
                new NamedTest("testEnvParserQuotesCommentsExportsAndEscapes", EnvShieldTestSuite::testEnvParserQuotesCommentsExportsAndEscapes),
                new NamedTest("testEnvParserDuplicateAndMalformedDetection", EnvShieldTestSuite::testEnvParserDuplicateAndMalformedDetection),
                new NamedTest("testEnvParserSchemaAnnotations", EnvShieldTestSuite::testEnvParserSchemaAnnotations),
                new NamedTest("testSchemaValidatorHappyPath", EnvShieldTestSuite::testSchemaValidatorHappyPath),
                new NamedTest("testSchemaValidatorMissingRequiredAndEmptyValues", EnvShieldTestSuite::testSchemaValidatorMissingRequiredAndEmptyValues),
                new NamedTest("testSchemaValidatorTypeErrors", EnvShieldTestSuite::testSchemaValidatorTypeErrors),
                new NamedTest("testSchemaValidatorStrictVsNormalMode", EnvShieldTestSuite::testSchemaValidatorStrictVsNormalMode),
                new NamedTest("testEnvDiffComparisonAndMasking", EnvShieldTestSuite::testEnvDiffComparisonAndMasking),
                new NamedTest("testEnvVaultSealAndUnsealRoundtrip", EnvShieldTestSuite::testEnvVaultSealAndUnsealRoundtrip),
                new NamedTest("testEnvVaultWrongPassphraseRejected", EnvShieldTestSuite::testEnvVaultWrongPassphraseRejected),
                new NamedTest("testEnvVaultTamperDetection", EnvShieldTestSuite::testEnvVaultTamperDetection),
                new NamedTest("testReportFormatterJsonAndSarif", EnvShieldTestSuite::testReportFormatterJsonAndSarif),
                new NamedTest("testEndToEndCliExecution", EnvShieldTestSuite::testEndToEndCliExecution)
        );

        int passed = 0;
        int failed = 0;
        List<String> failures = new ArrayList<>();
        long startNanos = System.nanoTime();

        System.out.println("Running envshield-audit test suite (" + tests.size() + " tests)...");
        for (NamedTest nt : tests) {
            long t0 = System.nanoTime();
            try {
                nt.test.execute();
                long ms = (System.nanoTime() - t0) / 1_000_000L;
                System.out.println("  [PASS] " + nt.name + " (" + ms + " ms)");
                passed++;
            } catch (Throwable t) {
                long ms = (System.nanoTime() - t0) / 1_000_000L;
                System.out.println("  [FAIL] " + nt.name + " (" + ms + " ms): " + t.getMessage());
                t.printStackTrace(System.out);
                failures.add(nt.name + ": " + t.getMessage());
                failed++;
            }
        }

        long totalMs = (System.nanoTime() - startNanos) / 1_000_000L;
        System.out.println();
        System.out.println("Test Summary: " + passed + " passed, " + failed + " failed, "
                + tests.size() + " total (" + totalMs + " ms)");

        if (failed > 0) {
            System.err.println("Failures:");
            for (String f : failures) {
                System.err.println("  - " + f);
            }
            System.exit(1);
        }
    }

    private static String tok(String... parts) {
        return String.join("", parts);
    }

    // -------------------------------------------------------------------------
    // Secret Detector Tests
    // -------------------------------------------------------------------------

    private static void testSecretRuleCatalogCount() {
        SecretDetector detector = new SecretDetector();
        assertTrue(detector.rules().size() >= 18,
                "Expected at least 18 curated rules, found " + detector.rules().size());
    }

    private static void testDetectOpenAiAndAnthropicKeys() {
        SecretDetector detector = new SecretDetector();
        String anthropic = tok("sk-ant-", "api03-", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
        String openaiProj = tok("sk-proj-", "9xK2mP7qR4tV8wZ1bN5cF3hJ6kL0dS2aE4uY8");
        String openaiLegacy = tok("sk-", "4fG8hJ2kL9mN3pQ7rS5tV1wX6yZ0aB2cD4eF8gH1");

        String doc = "ANTHROPIC_API_KEY=" + anthropic + "\n"
                + "OPENAI_PROJECT_KEY=" + openaiProj + "\n"
                + "OPENAI_KEY=" + openaiLegacy + "\n";

        List<Finding> findings = detector.scanContent("llm.env", doc);
        assertEquals(3, findings.size(), "Expected 3 LLM API key findings");
        assertHasRule(findings, "ANTHROPIC_API_KEY", Severity.CRITICAL);
        assertEquals(2L, findings.stream().filter(f -> f.ruleId().equals("OPENAI_API_KEY")).count(),
                "Expected 2 OPENAI_API_KEY findings");
    }

    private static void testDetectGitHubTokens() {
        SecretDetector detector = new SecretDetector();
        String classic = tok("ghp_", "9xK2mP7qR4tV8wZ1bN5cF3hJ6kL0dS2aE4uY");
        String fineGrained = tok("github_pat_", "11QWE9RTY8UIO7PAS6dfgh_",
                "XyZ9472618305kLmNpQrStUvWxYzBnMvCxZlKjHgFdSaQwErTyUiOp93725");
        String oauth = tok("gho_", "3pQ7rS5tV1wX6yZ0aB2cD4eF8gH1jK9mN2qR");
        String app = tok("ghs_", "7wZ1bN5cF3hJ6kL0dS2aE4uY9xK2mP4qR8tV");

        String content = String.join("\n",
                "GH_PAT=" + classic,
                "GH_FG=" + fineGrained,
                "GH_OAUTH=" + oauth,
                "GH_APP=" + app
        );

        List<Finding> findings = detector.scanContent("github.env", content);
        assertEquals(4, findings.size(), "Expected 4 GitHub token findings");
        assertHasRule(findings, "GITHUB_PAT_CLASSIC", Severity.CRITICAL);
        assertHasRule(findings, "GITHUB_PAT_FINE_GRAINED", Severity.CRITICAL);
        assertHasRule(findings, "GITHUB_OAUTH_TOKEN", Severity.CRITICAL);
        assertHasRule(findings, "GITHUB_APP_TOKEN", Severity.HIGH);
    }

    private static void testDetectAwsAndGcpCredentials() {
        SecretDetector detector = new SecretDetector();
        String awsId = tok("AKIA", "7Q9M2X4K8L3P5R6T");
        String awsSecret = tok("wJalrXUtnFEMI/", "K7MDENG/", "bPxRfiCY9xK2mP7qR4");
        String gcpKey = tok("AIza", "SyD9xK2mP7qR4tV8wZ1bN5cF3hJ6kL0dS2a");

        String content = "AWS_ACCESS_KEY_ID=" + awsId + "\n"
                + "AWS_SECRET_ACCESS_KEY=" + awsSecret + "\n"
                + "GOOGLE_API_KEY=" + gcpKey + "\n";

        List<Finding> findings = detector.scanContent("cloud.env", content);
        assertEquals(3, findings.size(), "Expected 3 AWS/GCP findings");
        assertHasRule(findings, "AWS_ACCESS_KEY_ID", Severity.CRITICAL);
        assertHasRule(findings, "AWS_SECRET_ACCESS_KEY", Severity.CRITICAL);
        assertHasRule(findings, "GCP_API_KEY", Severity.HIGH);
    }

    private static void testDetectStripeLiveAndTestKeys() {
        SecretDetector detector = new SecretDetector();
        String live = tok("sk_live_", "9xK2mP7qR4tV8wZ1bN5cF3hJ6kL0dS");
        String test = tok("sk_test_", "3pQ7rS5tV1wX6yZ0aB2cD4eF8gH1jK");

        List<Finding> findings = detector.scanContent("payments.env",
                "STRIPE_LIVE=" + live + "\nSTRIPE_TEST=" + test + "\n");
        assertEquals(2, findings.size(), "Expected 2 Stripe findings");
        assertHasRule(findings, "STRIPE_LIVE_KEY", Severity.CRITICAL);
        assertHasRule(findings, "STRIPE_TEST_KEY", Severity.MEDIUM);
    }

    private static void testDetectSlackDiscordTelegramTokens() {
        SecretDetector detector = new SecretDetector();
        String slack = tok("xoxb-", "482910374651-", "918273645019-", "QpLmNkJhGfDsAzXcVbNmRtYu");
        String webhook = tok("https://hooks.slack.com/services/", "T9A8B7C6D/", "B1E2F3G4H/", "9xK2mP7qR4tV8wZ1bN5cF3hJ");
        String discord = tok("MTE2ODU0NzIzNDU2Nzg5MDEyMw", ".", "G7h8I9", ".", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7");
        String telegram = tok("7194826350", ":", "AAH9xK2mP7qR4tV8wZ1bN5cF3hJ6kL0dS2a");

        String content = String.join("\n",
                "SLACK_BOT_TOKEN=" + slack,
                "SLACK_HOOK=" + webhook,
                "DISCORD_TOKEN=" + discord,
                "TG_TOKEN=" + telegram
        );

        List<Finding> findings = detector.scanContent("bots.env", content);
        assertEquals(4, findings.size(), "Expected 4 messaging bot findings");
        assertHasRule(findings, "SLACK_TOKEN", Severity.CRITICAL);
        assertHasRule(findings, "SLACK_WEBHOOK", Severity.HIGH);
        assertHasRule(findings, "DISCORD_BOT_TOKEN", Severity.CRITICAL);
        assertHasRule(findings, "TELEGRAM_BOT_TOKEN", Severity.HIGH);
    }

    private static void testDetectJwtPemAndDbUri() {
        SecretDetector detector = new SecretDetector();
        String jwt = tok("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9", ".",
                "eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6ImFkbWluIn0", ".",
                "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c");
        String pem = tok("-----BEGIN ", "RSA PRIVATE KEY-----");
        String dbReal = tok("postgresql://", "appuser:", "S3cr3tP4ss!9xK2m@", "db.prod.internal:5432/orders");
        String dbPlaceholder = tok("postgresql://", "postgres:", "changeme@", "localhost:5432/dev");

        String content = String.join("\n",
                "AUTH_JWT=" + jwt,
                pem,
                "DATABASE_URL=" + dbReal,
                "DEV_DATABASE_URL=" + dbPlaceholder
        );

        List<Finding> findings = detector.scanContent("infra.env", content);
        assertEquals(3, findings.size(), "Expected JWT, PEM, and real DB URI only (placeholder DB URI suppressed)");
        assertHasRule(findings, "JWT_TOKEN", Severity.HIGH);
        assertHasRule(findings, "PEM_PRIVATE_KEY", Severity.CRITICAL);
        Finding dbFinding = findings.stream().filter(f -> f.ruleId().equals("DB_CONNECTION_URI")).findFirst().orElseThrow();
        assertTrue(dbFinding.maskedPreview().contains(":****@"),
                "DB URI preview must mask password, got: " + dbFinding.maskedPreview());
        assertFalse(dbFinding.maskedPreview().contains("S3cr3tP4ss"),
                "DB URI preview must never expose plaintext password");
    }

    private static void testDetectPackageRegistryAndAiTokens() {
        SecretDetector detector = new SecretDetector();
        String sendgrid = tok("SG.", "A1b2C3d4E5f6G7h8I9j0K1", ".", "9xK2mP7qR4tV8wZ1bN5cF3hJ6kL0dS2aE4uY7zB1cD9");
        String npm = tok("npm_", "9xK2mP7qR4tV8wZ1bN5cF3hJ6kL0dS2aE4uY");
        String pypi = tok("pypi-AgEIcHlwaS5vcmc", "CjA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0U1");
        String hf = tok("hf_", "9xK2mP7qR4tV8wZ1bN5cF3hJ6kL0dS2aE4");

        String content = String.join("\n",
                "SENDGRID_KEY=" + sendgrid,
                "NPM_TOKEN=" + npm,
                "PYPI_TOKEN=" + pypi,
                "HF_TOKEN=" + hf
        );

        List<Finding> findings = detector.scanContent("ci.env", content);
        assertEquals(4, findings.size(), "Expected 4 package/service findings");
        assertHasRule(findings, "SENDGRID_API_KEY", Severity.HIGH);
        assertHasRule(findings, "NPM_ACCESS_TOKEN", Severity.CRITICAL);
        assertHasRule(findings, "PYPI_API_TOKEN", Severity.CRITICAL);
        assertHasRule(findings, "HUGGINGFACE_TOKEN", Severity.HIGH);
    }

    private static void testShannonEntropyCalculation() {
        assertEquals(0.0, EntropyAnalyzer.shannonEntropy(""), "Empty string entropy must be 0");
        assertEquals(0.0, EntropyAnalyzer.shannonEntropy("aaaaaaaaaa"), "Constant string entropy must be 0");
        double binaryEntropy = EntropyAnalyzer.shannonEntropy("abababab");
        assertTrue(Math.abs(binaryEntropy - 1.0) < 0.001, "Expected entropy ~1.0, got " + binaryEntropy);
        double highEntropy = EntropyAnalyzer.shannonEntropy("9xK2mP7qR4tV8wZ1bN5cF3hJ6kL0dS2a");
        assertTrue(highEntropy > 4.5, "Expected high entropy > 4.5, got " + highEntropy);
    }

    private static void testGenericHighEntropyAssignment() {
        SecretDetector detector = new SecretDetector();
        String randomSecret = tok("9xK2mP7q", "R4tV8wZ1", "bN5cF3hJ", "6kL0dS2a");
        String hexSecret = tok("4f8a9c1e7b3d2056", "a9e4c81f62b7d304", "9e1a2c4b");

        String content = "SESSION_SECRET=\"" + randomSecret + "\"\n"
                + "WEBHOOK_SIGNING_KEY=" + hexSecret + "\n";

        List<Finding> findings = detector.scanContent("app.env", content);
        assertEquals(2, findings.size(), "Expected 2 generic high-entropy findings");
        assertTrue(findings.stream().allMatch(f -> f.ruleId().equals(SecretDetector.GENERIC_ENTROPY_RULE_ID)),
                "Both findings should use GENERIC_HIGH_ENTROPY_SECRET");
    }

    private static void testPlaceholderAllowlistAndInlineSuppression() {
        SecretDetector detector = new SecretDetector();
        String realLooking = tok("ghp_", "9xK2mP7qR4tV8wZ1bN5cF3hJ6kL0dS2aE4uY");
        String content = String.join("\n",
                "API_KEY=YOUR_API_KEY_HERE_1234567890",
                "APP_SECRET=example_secret_value_not_real",
                "DB_PASSWORD=changeme_before_deploy_123",
                "AUTH_TOKEN=xxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                "DYNAMIC_SECRET=${PROD_SECRET_FROM_VAULT}",
                "TEMPLATE_TOKEN=<REPLACE_WITH_TOKEN>",
                "PUBLIC_KEY=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA",
                "SUPPRESSED_GH=" + realLooking + " # envshield:ignore",
                "ALLOWLIST_GH=" + realLooking + " # pragma: allowlist secret"
        );

        List<Finding> findings = detector.scanContent(".env.example", content);
        assertEquals(0, findings.size(),
                "Placeholders, public keys, and inline-suppressed lines must yield 0 findings, got: " + findings);
    }

    private static void testSecretMasking() {
        assertEquals("****", EntropyAnalyzer.maskSecret("short123"), "Short secrets must fully mask");
        String masked = EntropyAnalyzer.maskSecret(tok("sk_live_", "9xK2mP7qR4tV8wZ1bN5cF3hJ6kL0dS"));
        assertTrue(masked.startsWith("sk_liv") && masked.endsWith("L0dS") && masked.contains("..."),
                "Long secrets should keep only tiny prefix/suffix: " + masked);
        assertFalse(masked.contains("9xK2mP7qR4tV"), "Middle of secret must not appear in masked output");
    }

    // -------------------------------------------------------------------------
    // RepoScanner & IgnoreMatcher Tests
    // -------------------------------------------------------------------------

    private static void testRepoScannerSkipsExcludedDirsAndBinaries() throws IOException {
        Path tmp = Files.createTempDirectory("envshield-scan-test-");
        try {
            String leaked = tok("ghp_", "9xK2mP7qR4tV8wZ1bN5cF3hJ6kL0dS2aE4uY");
            writeFile(tmp.resolve(".git/config"), "token=" + leaked);
            writeFile(tmp.resolve("node_modules/pkg/index.js"), "const t = '" + leaked + "';");
            writeFile(tmp.resolve("target/out.txt"), leaked);
            writeFile(tmp.resolve("build/out.txt"), leaked);
            writeFile(tmp.resolve("secrets.env.vault"), "ENVSHIELD_VAULT_V1\n" + leaked);
            Files.write(tmp.resolve("binary.dat"), new byte[]{0x00, 0x01, 0x02, 0x03, 0x7F});
            writeFile(tmp.resolve("config/app.env"), "GITHUB_TOKEN=" + leaked + "\n");

            RepoScanner scanner = new RepoScanner();
            ScanResult result = scanner.scan(tmp, Severity.LOW);

            assertEquals(1, result.findings().size(), "Expected exactly 1 finding from config/app.env");
            assertEquals("config/app.env", result.findings().get(0).file(), "Unexpected finding path");
            assertEquals(1, result.filesScanned(), "Expected only 1 text file scanned");
            assertTrue(result.filesSkipped() >= 2, "Expected binary and vault files to be skipped");
        } finally {
            deleteRecursively(tmp);
        }
    }

    private static void testRepoScannerHonorsEnvShieldIgnore() throws IOException {
        Path tmp = Files.createTempDirectory("envshield-ignore-test-");
        try {
            String leaked = tok("sk_live_", "9xK2mP7qR4tV8wZ1bN5cF3hJ6kL0dS");
            writeFile(tmp.resolve(".envshieldignore"), String.join("\n",
                    "# Ignore test fixtures and local overrides",
                    "fixtures/",
                    "*.local",
                    "!keep.local",
                    "ignored.env"
            ));
            writeFile(tmp.resolve("fixtures/sample.env"), "STRIPE=" + leaked);
            writeFile(tmp.resolve("dev.local"), "STRIPE=" + leaked);
            writeFile(tmp.resolve("ignored.env"), "STRIPE=" + leaked);
            writeFile(tmp.resolve("keep.local"), "STRIPE=" + leaked);

            IgnoreMatcher matcher = IgnoreMatcher.loadFromDirectory(tmp);
            assertTrue(matcher.isIgnored("fixtures/sample.env", false), "Parent directory rule should match child");
            assertTrue(matcher.isIgnored("dev.local", false), "*.local should be ignored");
            assertFalse(matcher.isIgnored("keep.local", false), "Negated !keep.local should NOT be ignored");

            RepoScanner scanner = new RepoScanner();
            ScanResult result = scanner.scan(tmp, Severity.LOW);
            assertEquals(1, result.findings().size(), "Only keep.local should produce a finding");
            assertEquals("keep.local", result.findings().get(0).file(), "Expected finding in keep.local");
        } finally {
            deleteRecursively(tmp);
        }
    }

    private static void testRepoScannerMinSeverityFiltering() throws IOException {
        Path tmp = Files.createTempDirectory("envshield-sev-test-");
        try {
            String stripeTest = tok("sk_test_", "3pQ7rS5tV1wX6yZ0aB2cD4eF8gH1jK"); // MEDIUM
            String gcp = tok("AIza", "SyD9xK2mP7qR4tV8wZ1bN5cF3hJ6kL0dS2a");       // HIGH
            String stripeLive = tok("sk_live_", "9xK2mP7qR4tV8wZ1bN5cF3hJ6kL0dS"); // CRITICAL

            writeFile(tmp.resolve("keys.env"), String.join("\n",
                    "TEST_K=" + stripeTest,
                    "GCP_K=" + gcp,
                    "LIVE_K=" + stripeLive
            ));

            RepoScanner scanner = new RepoScanner();
            assertEquals(3, scanner.scan(tmp, Severity.MEDIUM).findings().size(), "MEDIUM+ should return 3");
            assertEquals(2, scanner.scan(tmp, Severity.HIGH).findings().size(), "HIGH+ should return 2");
            assertEquals(1, scanner.scan(tmp, Severity.CRITICAL).findings().size(), "CRITICAL should return 1");
        } finally {
            deleteRecursively(tmp);
        }
    }

    private static void testZeroScannedFilesReportsNoFilesScanned() throws IOException {
        Path tmp = Files.createTempDirectory("envshield-oversize-test-");
        try {
            byte[] big = new byte[5 * 1024 * 1024 + 64];
            java.util.Arrays.fill(big, (byte) 'a');
            Files.write(tmp.resolve("huge.txt"), big);

            RepoScanner scanner = new RepoScanner();
            ScanResult result = scanner.scan(tmp, Severity.LOW);
            assertEquals(0, result.filesScanned(), "Oversize file (>5 MiB) must not be counted as scanned");
            assertTrue(result.filesSkipped() >= 1, "Oversize file must be counted as skipped");

            String table = ReportFormatter.formatScanTable(result, false);
            assertTrue(table.contains("NO FILES SCANNED"), "Table must report NO FILES SCANNED");
            assertFalse(table.contains("PASS No secrets detected"), "Table must NOT report PASS when 0 files scanned");

            String json = ReportFormatter.formatScanJson(result);
            assertTrue(json.contains("\"NO_FILES_SCANNED\""), "JSON must include NO_FILES_SCANNED status");

            String sarif = ReportFormatter.formatScanSarif(result);
            assertTrue(sarif.contains("\"NO_FILES_SCANNED\""), "SARIF must include NO_FILES_SCANNED status");
        } finally {
            deleteRecursively(tmp);
        }
    }

    // -------------------------------------------------------------------------
    // EnvParser & SchemaValidator & EnvDiff Tests
    // -------------------------------------------------------------------------

    private static void testEnvParserQuotesCommentsExportsAndEscapes() {
        String content = String.join("\n",
                "# Top-level comment",
                "",
                "export PORT=8080 # @type:port @required",
                "DOUBLE_VAL=\"line1\\nline2\\t\\\"quoted\\\"\" # inline note",
                "SINGLE_VAL='literal\\n$VALUE' # another comment",
                "BRAND_COLOR=#ff00aa",
                "EMPTY_WITH_SCHEMA= # @type:url @required"
        );

        EnvDocument doc = EnvParser.parseString(".env", content);
        assertEquals(0, doc.parseIssues().size(), "Expected 0 parse issues");
        assertEquals(0, doc.duplicates().size(), "Expected 0 duplicates");
        assertEquals(5, doc.entries().size(), "Expected 5 entries");

        EnvEntry port = doc.get("PORT");
        assertTrue(port.exported(), "PORT should be marked exported");
        assertEquals("8080", port.value(), "PORT value mismatch");
        assertEquals(FieldSchema.FieldType.PORT, port.schema().type(), "PORT schema type mismatch");
        assertTrue(port.schema().required(), "PORT should be required");

        assertEquals("line1\nline2\t\"quoted\"", doc.get("DOUBLE_VAL").value(), "Double quote escapes failed");
        assertEquals("literal\\n$VALUE", doc.get("SINGLE_VAL").value(), "Single quotes must stay literal");
        assertEquals("#ff00aa", doc.get("BRAND_COLOR").value(), "Hex color value should not be treated as comment");
        assertEquals("", doc.get("EMPTY_WITH_SCHEMA").value(), "Empty value with schema comment should parse empty");
        assertEquals(FieldSchema.FieldType.URL, doc.get("EMPTY_WITH_SCHEMA").schema().type(), "Schema type on empty value failed");
    }

    private static void testEnvParserDuplicateAndMalformedDetection() {
        String content = String.join("\n",
                "APP_NAME=alpha",
                "INVALID_LINE_WITHOUT_EQUALS",
                "UNCLOSED=\"missing quote",
                "APP_NAME=beta"
        );

        EnvDocument doc = EnvParser.parseString("broken.env", content);
        assertEquals(1, doc.duplicates().size(), "Expected 1 duplicate key");
        assertEquals("APP_NAME", doc.duplicates().get(0).key(), "Duplicate key name mismatch");
        assertEquals(1, doc.duplicates().get(0).firstLine(), "First line mismatch");
        assertEquals(4, doc.duplicates().get(0).duplicateLine(), "Duplicate line mismatch");
        assertEquals(2, doc.parseIssues().size(), "Expected 2 parse issues (malformed + unclosed quote)");
    }

    private static void testEnvParserSchemaAnnotations() {
        String schema = String.join("\n",
                "PORT=8080 # @type:port @required",
                "WORKERS=4 # @type:int",
                "DEBUG=false # @type:bool",
                "DATABASE_URL= # @type:url @required",
                "ADMIN_EMAIL=ops@example.com # @type:email @required",
                "TENANT_ID= # @type:uuid @optional",
                "NODE_ENV=production # @type:enum(development,staging,production) @required"
        );

        EnvDocument doc = EnvParser.parseString(".env.example", schema);
        assertEquals(0, doc.parseIssues().size(), "Schema should parse cleanly");
        assertEquals(FieldSchema.FieldType.PORT, doc.get("PORT").schema().type(), "PORT type");
        assertEquals(FieldSchema.FieldType.INT, doc.get("WORKERS").schema().type(), "INT type");
        assertEquals(FieldSchema.FieldType.BOOL, doc.get("DEBUG").schema().type(), "BOOL type");
        assertEquals(FieldSchema.FieldType.URL, doc.get("DATABASE_URL").schema().type(), "URL type");
        assertEquals(FieldSchema.FieldType.EMAIL, doc.get("ADMIN_EMAIL").schema().type(), "EMAIL type");
        assertEquals(FieldSchema.FieldType.UUID, doc.get("TENANT_ID").schema().type(), "UUID type");
        assertTrue(doc.get("TENANT_ID").schema().optional(), "TENANT_ID should be optional");
        assertEquals(FieldSchema.FieldType.ENUM, doc.get("NODE_ENV").schema().type(), "ENUM type");
        assertEquals(List.of("development", "staging", "production"), doc.get("NODE_ENV").schema().enumValues(),
                "ENUM allowed values mismatch");
    }

    private static void testSchemaValidatorHappyPath() {
        EnvDocument schema = EnvParser.parseString(".env.example", String.join("\n",
                "PORT=8080 # @type:port @required",
                "WORKERS=4 # @type:int @required",
                "DEBUG=false # @type:bool",
                "DATABASE_URL= # @type:url @required",
                "SUPPORT_EMAIL=ops@example.com # @type:email @required",
                "SERVICE_UUID= # @type:uuid @required",
                "APP_ENV=dev # @type:enum(dev,staging,prod) @required",
                "OPTIONAL_FLAG= # @type:bool @optional"
        ));

        EnvDocument env = EnvParser.parseString(".env", String.join("\n",
                "PORT=3000",
                "WORKERS=16",
                "DEBUG=true",
                "DATABASE_URL=postgresql://db.internal:5432/app",
                "SUPPORT_EMAIL=admin@frizensqd.dev",
                "SERVICE_UUID=550e8400-e29b-41d4-a716-446655440000",
                "APP_ENV=prod"
        ));

        SchemaValidator validator = new SchemaValidator();
        SchemaValidator.ValidationReport report = validator.validate(env, schema, true);
        assertTrue(report.isValid(true), "Expected strict validation to pass, issues: " + report.issues());
        assertEquals(0, report.issues().size(), "Expected 0 issues");
    }

    private static void testSchemaValidatorMissingRequiredAndEmptyValues() {
        EnvDocument schema = EnvParser.parseString(".env.example", String.join("\n",
                "DATABASE_URL= # @type:url @required",
                "API_ENDPOINT= # @type:url @required"
        ));
        EnvDocument env = EnvParser.parseString(".env", "DATABASE_URL=\n");

        SchemaValidator.ValidationReport report = new SchemaValidator().validate(env, schema, false);
        assertFalse(report.isValid(false), "Validation must fail");
        assertEquals(2L, report.errorCount(), "Expected 2 errors (empty required + missing required)");
        assertTrue(report.issues().stream().anyMatch(i -> i.code().equals("EMPTY_REQUIRED_VALUE")),
                "Missing EMPTY_REQUIRED_VALUE");
        assertTrue(report.issues().stream().anyMatch(i -> i.code().equals("MISSING_REQUIRED_KEY")),
                "Missing MISSING_REQUIRED_KEY");
    }

    private static void testSchemaValidatorTypeErrors() {
        EnvDocument schema = EnvParser.parseString(".env.example", String.join("\n",
                "PORT=8080 # @type:port @required",
                "WORKERS=4 # @type:int @required",
                "DEBUG=false # @type:bool @required",
                "DATABASE_URL= # @type:url @required",
                "SUPPORT_EMAIL= # @type:email @required",
                "SERVICE_UUID= # @type:uuid @required",
                "APP_ENV= # @type:enum(dev,staging,prod) @required"
        ));
        EnvDocument env = EnvParser.parseString(".env", String.join("\n",
                "PORT=99999",
                "WORKERS=four",
                "DEBUG=maybe",
                "DATABASE_URL=not-a-url",
                "SUPPORT_EMAIL=invalid-email@",
                "SERVICE_UUID=not-a-uuid",
                "APP_ENV=qa"
        ));

        SchemaValidator.ValidationReport report = new SchemaValidator().validate(env, schema, false);
        assertFalse(report.isValid(false), "All 7 invalid typed values should fail");
        assertEquals(7L, report.errorCount(), "Expected 7 TYPE_MISMATCH errors");
        assertTrue(report.issues().stream().allMatch(i -> i.code().equals("TYPE_MISMATCH")),
                "All errors should be TYPE_MISMATCH");
    }

    private static void testSchemaValidatorStrictVsNormalMode() {
        EnvDocument schema = EnvParser.parseString(".env.example", String.join("\n",
                "PORT=8080 # @type:port @required",
                "LOG_LEVEL=info"
        ));
        EnvDocument env = EnvParser.parseString(".env", String.join("\n",
                "PORT=8080",
                "EXTRA_KEY=something"
        ));

        SchemaValidator validator = new SchemaValidator();
        SchemaValidator.ValidationReport normalReport = validator.validate(env, schema, false);
        assertTrue(normalReport.isValid(false), "Normal mode should pass with warnings only");
        assertEquals(0L, normalReport.errorCount(), "Normal mode should have 0 errors");
        assertEquals(2L, normalReport.warningCount(), "Normal mode should report missing non-required + extra key");

        SchemaValidator.ValidationReport strictReport = validator.validate(env, schema, true);
        assertFalse(strictReport.isValid(true), "Strict mode must fail on warnings/extra keys");
        assertEquals(2L, strictReport.errorCount(), "Strict mode should promote warnings to errors");
    }

    private static void testEnvDiffComparisonAndMasking() {
        EnvDocument docA = EnvParser.parseString("a.env", String.join("\n",
                "SHARED=same",
                "ONLY_A=12345",
                "CHANGED=super_secret_old_value_999"
        ));
        EnvDocument docB = EnvParser.parseString("b.env", String.join("\n",
                "SHARED=same",
                "ONLY_B=67890",
                "CHANGED=super_secret_new_value_888"
        ));

        EnvDiff.DiffResult diff = EnvDiff.compare(docA, docB);
        assertTrue(diff.hasDifferences(), "Diff should detect differences");
        assertEquals(List.of("ONLY_A"), diff.onlyInA(), "onlyInA mismatch");
        assertEquals(List.of("ONLY_B"), diff.onlyInB(), "onlyInB mismatch");
        assertEquals(1, diff.differentValues().size(), "changed count mismatch");
        assertEquals(List.of("SHARED"), diff.identicalKeys(), "identical mismatch");

        String maskedTable = ReportFormatter.formatDiffTable(diff, "a.env", "b.env", false, false);
        assertFalse(maskedTable.contains("super_secret_old_value_999"), "Masked diff must not leak raw old value");
        assertFalse(maskedTable.contains("super_secret_new_value_888"), "Masked diff must not leak raw new value");
    }

    // -------------------------------------------------------------------------
    // EnvVault AES-256-GCM Tests
    // -------------------------------------------------------------------------

    private static void testEnvVaultSealAndUnsealRoundtrip() throws Exception {
        EnvVault vault = new EnvVault();
        assertEquals(200_000, vault.iterations(), "Default PBKDF2 iterations must be 200,000");

        String plaintext = "PORT=8080\nDATABASE_URL="
                + tok("postgresql://", "u:", "p@host:5432/db")
                + "\nGREETING=\"Привет, мир!\"\n";
        char[] pass = "correct-horse-battery-staple-2026".toCharArray();

        String envelope1 = vault.sealString(plaintext, pass);
        String envelope2 = vault.sealString(plaintext, pass);

        assertTrue(envelope1.startsWith("ENVSHIELD_VAULT_V1\n"), "Envelope must start with ENVSHIELD_VAULT_V1 header");
        assertFalse(envelope1.contains("postgresql://"), "Ciphertext must not contain plaintext");
        assertFalse(envelope1.equals(envelope2), "Unique random salt and IV must produce distinct ciphertexts");

        String decrypted1 = vault.unsealString(envelope1, pass);
        String decrypted2 = vault.unsealString(envelope2, pass);
        assertEquals(plaintext, decrypted1, "Roundtrip decryption #1 mismatch");
        assertEquals(plaintext, decrypted2, "Roundtrip decryption #2 mismatch");
    }

    private static void testEnvVaultWrongPassphraseRejected() throws Exception {
        EnvVault vault = new EnvVault();
        String envelope = vault.sealString("SECRET=topsecret", "right-passphrase".toCharArray());

        boolean failed = false;
        try {
            vault.unsealString(envelope, "wrong-passphrase".toCharArray());
        } catch (VaultException e) {
            failed = true;
            assertTrue(e.getMessage().toLowerCase().contains("authentication failed"),
                    "Expected authentication failure message, got: " + e.getMessage());
        }
        assertTrue(failed, "Decryption with wrong passphrase must throw VaultException");
    }

    private static void testEnvVaultTamperDetection() throws Exception {
        EnvVault vault = new EnvVault();
        String envelope = vault.sealString("API_KEY=sensitive-production-value", "vault-pass-2026".toCharArray());

        String[] parts = envelope.split("\n", 2);
        byte[] raw = Base64.getDecoder().decode(parts[1].replaceAll("\\s+", ""));

        // Tamper 1: flip a bit in the ciphertext/tag region (last byte)
        byte[] tamperedCiphertext = raw.clone();
        tamperedCiphertext[tamperedCiphertext.length - 1] ^= 0x01;
        String tamperedEnv1 = parts[0] + "\n" + Base64.getEncoder().encodeToString(tamperedCiphertext) + "\n";

        boolean caughtCiphertextTamper = false;
        try {
            vault.unsealString(tamperedEnv1, "vault-pass-2026".toCharArray());
        } catch (VaultException e) {
            caughtCiphertextTamper = true;
        }
        assertTrue(caughtCiphertextTamper, "Tampered ciphertext/tag must be rejected");

        // Tamper 2: flip a bit in the AAD-authenticated salt/IV region
        byte[] tamperedSalt = raw.clone();
        tamperedSalt[10] ^= 0x04;
        String tamperedEnv2 = parts[0] + "\n" + Base64.getEncoder().encodeToString(tamperedSalt) + "\n";

        boolean caughtHeaderTamper = false;
        try {
            vault.unsealString(tamperedEnv2, "vault-pass-2026".toCharArray());
        } catch (VaultException e) {
            caughtHeaderTamper = true;
        }
        assertTrue(caughtHeaderTamper, "Tampered salt/metadata must be rejected by GCM AAD");
    }

    // -------------------------------------------------------------------------
    // Report Formatting Tests
    // -------------------------------------------------------------------------

    private static void testReportFormatterJsonAndSarif() {
        Finding finding = new Finding(
                "src/config.env",
                12,
                9,
                "AWS_ACCESS_KEY_ID",
                "AWS Access Key ID",
                Severity.CRITICAL,
                "AKIA7Q...1W9Z",
                4.12,
                "Deactivate and rotate the AWS IAM key."
        );
        ScanResult result = new ScanResult("/repo", List.of(finding), 5, 2, 14L);

        String json = ReportFormatter.formatScanJson(result);
        assertTrue(json.contains("\"name\": \"envshield-audit\""), "JSON missing tool name");
        assertTrue(json.contains("\"ruleId\": \"AWS_ACCESS_KEY_ID\""), "JSON missing ruleId");
        assertTrue(json.contains("\"entropy\": 4.12"), "JSON missing entropy");
        assertTrue(json.contains("\"totalFindings\": 1"), "JSON missing totalFindings");

        String sarif = ReportFormatter.formatScanSarif(result);
        assertTrue(sarif.contains("\"$schema\": \"https://json.schemastore.org/sarif-2.1.0.json\""),
                "SARIF missing 2.1.0 schema");
        assertTrue(sarif.contains("\"version\": \"2.1.0\""), "SARIF missing version 2.1.0");
        assertTrue(sarif.contains("\"id\": \"AWS_ACCESS_KEY_ID\""), "SARIF missing rule definition");
        assertTrue(sarif.contains("\"uri\": \"src/config.env\""), "SARIF missing artifact URI");
        assertTrue(sarif.contains("\"startLine\": 12"), "SARIF missing startLine");
        assertTrue(sarif.contains("\"startColumn\": 9"), "SARIF missing startColumn");

        String table = ReportFormatter.formatScanTable(result, false);
        assertTrue(table.contains("CRITICAL") && table.contains("AWS_ACCESS_KEY_ID")
                && table.contains("src/config.env:12:9"), "Table output missing key columns");
    }

    // -------------------------------------------------------------------------
    // End-to-End CLI Tests
    // -------------------------------------------------------------------------

    private static void testEndToEndCliExecution() throws IOException {
        Path tmp = Files.createTempDirectory("envshield-cli-e2e-");
        try {
            // --version and --help and usage error
            CliOut ver = runCli(new String[]{"--version"}, Map.of());
            assertEquals(Main.EXIT_OK, ver.code, "--version exit code");
            assertTrue(ver.stdout.contains("envshield-audit 1.0.0"), "--version output mismatch");

            CliOut help = runCli(new String[]{"--help", "--no-color"}, Map.of());
            assertEquals(Main.EXIT_OK, help.code, "--help exit code");
            assertTrue(help.stdout.contains("scan [path]") && help.stdout.contains("unseal"), "--help text incomplete");

            CliOut usage = runCli(new String[]{"unknown-cmd", "--no-color"}, Map.of());
            assertEquals(Main.EXIT_USAGE, usage.code, "Unknown command must exit 2");

            // scan fixtures
            Path cleanDir = tmp.resolve("clean");
            writeFile(cleanDir.resolve(".env.example"), "PORT=8080 # @type:port @required\nAPP_SECRET=YOUR_API_KEY\n");
            CliOut cleanScan = runCli(new String[]{"scan", cleanDir.toString(), "--fail-on-findings", "--no-color"}, Map.of());
            assertEquals(Main.EXIT_OK, cleanScan.code, "Clean scan must exit 0");

            Path dirtyDir = tmp.resolve("dirty");
            String leaked = tok("ghp_", "9xK2mP7qR4tV8wZ1bN5cF3hJ6kL0dS2aE4uY");
            writeFile(dirtyDir.resolve("app.env"), "GITHUB_TOKEN=" + leaked + "\n");
            Path sarifOut = tmp.resolve("report.sarif");

            CliOut dirtyAudit = runCli(new String[]{
                    "scan", dirtyDir.toString(), "--format", "sarif", "--output", sarifOut.toString(), "--no-color"
            }, Map.of());
            assertEquals(Main.EXIT_OK, dirtyAudit.code, "Scan without --fail-on-findings should exit 0");
            assertTrue(Files.isRegularFile(sarifOut), "SARIF output file should be created");
            assertTrue(Files.readString(sarifOut, StandardCharsets.UTF_8).contains("GITHUB_PAT_CLASSIC"),
                    "SARIF file should contain finding");

            CliOut dirtyFail = runCli(new String[]{
                    "scan", dirtyDir.toString(), "--fail-on-findings", "--no-color"
            }, Map.of());
            assertEquals(Main.EXIT_FAILURE, dirtyFail.code, "Scan with --fail-on-findings must exit 1");

            // validate fixtures
            Path schemaFile = tmp.resolve(".env.example");
            Path validEnv = tmp.resolve("valid.env");
            Path invalidEnv = tmp.resolve("invalid.env");
            writeFile(schemaFile, "PORT=8080 # @type:port @required\nDEBUG=false # @type:bool\n");
            writeFile(validEnv, "PORT=3000\nDEBUG=true\n");
            writeFile(invalidEnv, "PORT=notaport\nEXTRA=1\n");

            CliOut valOk = runCli(new String[]{
                    "validate", "--env", validEnv.toString(), "--schema", schemaFile.toString(), "--strict", "--no-color"
            }, Map.of());
            assertEquals(Main.EXIT_OK, valOk.code, "Valid .env must exit 0");

            CliOut valFail = runCli(new String[]{
                    "validate", "--env", invalidEnv.toString(), "--schema", schemaFile.toString(), "--no-color"
            }, Map.of());
            assertEquals(Main.EXIT_FAILURE, valFail.code, "Invalid .env must exit 1");

            // diff fixtures
            CliOut diffOut = runCli(new String[]{
                    "diff", validEnv.toString(), invalidEnv.toString(), "--no-color"
            }, Map.of());
            assertEquals(Main.EXIT_OK, diffOut.code, "diff should exit 0");
            assertTrue(diffOut.stdout.contains("EXTRA") && diffOut.stdout.contains("PORT"), "diff output missing keys");

            // seal / unseal via ENVSHIELD_PASSPHRASE and --passphrase
            Path vaultFile = tmp.resolve("secrets.env.vault");
            Path recoveredFile = tmp.resolve("recovered.env");
            Map<String, String> vaultEnv = Map.of(Main.PASSPHRASE_ENV_VAR, "ci-vault-secret-2026");

            CliOut sealOut = runCli(new String[]{
                    "seal", validEnv.toString(), vaultFile.toString(), "--no-color"
            }, vaultEnv);
            assertEquals(Main.EXIT_OK, sealOut.code, "seal via ENVSHIELD_PASSPHRASE must exit 0");
            assertTrue(Files.readString(vaultFile, StandardCharsets.UTF_8).startsWith("ENVSHIELD_VAULT_V1"),
                    "Vault file missing header");

            CliOut unsealOk = runCli(new String[]{
                    "unseal", vaultFile.toString(), recoveredFile.toString(), "--passphrase", "ci-vault-secret-2026", "--no-color"
            }, Map.of());
            assertEquals(Main.EXIT_OK, unsealOk.code, "unseal with matching passphrase must exit 0");
            assertEquals(Files.readString(validEnv, StandardCharsets.UTF_8),
                    Files.readString(recoveredFile, StandardCharsets.UTF_8),
                    "Unsealed file must match original byte-for-byte");

            CliOut unsealBad = runCli(new String[]{
                    "unseal", vaultFile.toString(), recoveredFile.toString(), "--passphrase", "bad-pass", "--no-color"
            }, Map.of());
            assertEquals(Main.EXIT_FAILURE, unsealBad.code, "unseal with wrong passphrase must exit 1");
        } finally {
            deleteRecursively(tmp);
        }
    }

    // -------------------------------------------------------------------------
    // Helpers & Assertions
    // -------------------------------------------------------------------------

    private record CliOut(int code, String stdout, String stderr) {
    }

    private static CliOut runCli(String[] args, Map<String, String> env) {
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        int code = Main.run(
                args,
                new PrintStream(outBuf, true, StandardCharsets.UTF_8),
                new PrintStream(errBuf, true, StandardCharsets.UTF_8),
                env
        );
        return new CliOut(
                code,
                outBuf.toString(StandardCharsets.UTF_8),
                errBuf.toString(StandardCharsets.UTF_8)
        );
    }

    private static void writeFile(Path path, String content) throws IOException {
        Path parent = path.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Files.writeString(path, content, StandardCharsets.UTF_8);
    }

    private static void deleteRecursively(Path dir) throws IOException {
        if (!Files.exists(dir)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(dir)) {
            walk.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                    // Best-effort cleanup for temp fixtures
                }
            });
        }
    }

    private static void assertHasRule(List<Finding> findings, String ruleId, Severity expectedSeverity) {
        Finding match = findings.stream()
                .filter(f -> f.ruleId().equals(ruleId))
                .findFirst()
                .orElseThrow(() -> new AssertionError("Expected finding for rule " + ruleId + ", got: " + findings));
        assertEquals(expectedSeverity, match.severity(), "Severity mismatch for rule " + ruleId);
    }

    private static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    private static void assertFalse(boolean condition, String message) {
        if (condition) {
            throw new AssertionError(message);
        }
    }

    private static void assertEquals(Object expected, Object actual, String message) {
        if (!java.util.Objects.equals(expected, actual)) {
            throw new AssertionError(message + " (expected: <" + expected + ">, actual: <" + actual + ">)");
        }
    }
}
