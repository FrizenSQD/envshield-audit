package dev.frizensqd.envshield.scanner;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileVisitResult;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.SimpleFileVisitor;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Recursive repository scanner that skips build/vendor directories, binary files,
 * oversized blobs, and paths matching {@code .envshieldignore}.
 */
public final class RepoScanner {

    public static final long DEFAULT_MAX_FILE_BYTES = 5L * 1024L * 1024L;
    private static final int BINARY_SNIFF_BYTES = 8192;

    private static final Set<String> DEFAULT_EXCLUDED_DIRS = Set.of(
            ".git",
            ".hg",
            ".svn",
            "node_modules",
            "target",
            "build",
            "out",
            "dist",
            ".gradle",
            ".idea",
            ".vscode",
            "__pycache__",
            ".venv",
            "venv",
            "vendor",
            ".next",
            "release-artifacts"
    );

    private static final Set<String> BINARY_EXTENSIONS = Set.of(
            ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tiff",
            ".pdf", ".zip", ".jar", ".war", ".ear", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar",
            ".class", ".exe", ".dll", ".so", ".dylib", ".o", ".obj", ".a", ".lib", ".wasm",
            ".woff", ".woff2", ".ttf", ".otf", ".eot",
            ".mp3", ".mp4", ".wav", ".flac", ".avi", ".mkv", ".mov",
            ".sqlite", ".sqlite3", ".db", ".bin", ".dat", ".pyc", ".pyo",
            ".vault"
    );

    private final SecretDetector detector;
    private final long maxFileBytes;

    public RepoScanner() {
        this(new SecretDetector(), DEFAULT_MAX_FILE_BYTES);
    }

    public RepoScanner(SecretDetector detector, long maxFileBytes) {
        this.detector = detector;
        this.maxFileBytes = maxFileBytes;
    }

    /**
     * Scans a file or directory recursively and filters findings by {@code minSeverity}.
     */
    public ScanResult scan(Path targetPath, Severity minSeverity) throws IOException {
        long startNanos = System.nanoTime();
        Path normalizedRoot = targetPath.toAbsolutePath().normalize();
        if (!Files.exists(normalizedRoot)) {
            throw new IOException("Scan target does not exist: " + targetPath);
        }

        List<Finding> allFindings = new ArrayList<>();
        int[] stats = new int[2]; // [0] = scanned, [1] = skipped

        if (Files.isRegularFile(normalizedRoot)) {
            scanSingleFile(normalizedRoot, normalizedRoot.getFileName().toString(), minSeverity, allFindings, stats);
        } else {
            IgnoreMatcher ignoreMatcher = IgnoreMatcher.loadFromDirectory(normalizedRoot);
            Files.walkFileTree(normalizedRoot, new SimpleFileVisitor<>() {
                @Override
                public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                    if (dir.equals(normalizedRoot)) {
                        return FileVisitResult.CONTINUE;
                    }
                    String dirName = dir.getFileName().toString();
                    if (DEFAULT_EXCLUDED_DIRS.contains(dirName)) {
                        return FileVisitResult.SKIP_SUBTREE;
                    }
                    String relPath = toUnixRelative(normalizedRoot, dir);
                    if (ignoreMatcher.isIgnored(relPath, true)) {
                        return FileVisitResult.SKIP_SUBTREE;
                    }
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                    if (!attrs.isRegularFile()) {
                        return FileVisitResult.CONTINUE;
                    }
                    String relPath = toUnixRelative(normalizedRoot, file);
                    if (ignoreMatcher.isIgnored(relPath, false)) {
                        stats[1]++;
                        return FileVisitResult.CONTINUE;
                    }
                    scanSingleFile(file, relPath, minSeverity, allFindings, stats);
                    return FileVisitResult.CONTINUE;
                }

                @Override
                public FileVisitResult visitFileFailed(Path file, IOException exc) {
                    stats[1]++;
                    return FileVisitResult.CONTINUE;
                }
            });
        }

        Collections.sort(allFindings);
        long durationMs = Math.max(0L, (System.nanoTime() - startNanos) / 1_000_000L);
        return new ScanResult(normalizedRoot.toString(), allFindings, stats[0], stats[1], durationMs);
    }

    private void scanSingleFile(
            Path file,
            String displayPath,
            Severity minSeverity,
            List<Finding> out,
            int[] stats
    ) {
        try {
            long size = Files.size(file);
            if (size == 0 || size > maxFileBytes || hasBinaryExtension(file) || isBinaryContent(file)) {
                stats[1]++;
                return;
            }
            byte[] rawBytes = Files.readAllBytes(file);
            String content = new String(rawBytes, StandardCharsets.UTF_8);
            if (content.startsWith("ENVSHIELD_VAULT_V1")) {
                stats[1]++;
                return;
            }
            stats[0]++;
            List<Finding> fileFindings = detector.scanContent(displayPath, content);
            for (Finding finding : fileFindings) {
                if (finding.severity().meetsMinimum(minSeverity)) {
                    out.add(finding);
                }
            }
        } catch (IOException | SecurityException e) {
            stats[1]++;
        }
    }

    static boolean hasBinaryExtension(Path file) {
        String name = file.getFileName().toString().toLowerCase(Locale.ROOT);
        for (String ext : BINARY_EXTENSIONS) {
            if (name.endsWith(ext)) {
                return true;
            }
        }
        return false;
    }

    static boolean isBinaryContent(Path file) throws IOException {
        byte[] buffer = new byte[BINARY_SNIFF_BYTES];
        try (InputStream in = Files.newInputStream(file)) {
            int read = in.read(buffer);
            if (read <= 0) {
                return false;
            }
            int nonPrintable = 0;
            for (int i = 0; i < read; i++) {
                int b = buffer[i] & 0xFF;
                if (b == 0) {
                    return true;
                }
                if (b < 0x09 || (b > 0x0D && b < 0x20)) {
                    nonPrintable++;
                }
            }
            return ((double) nonPrintable / read) > 0.30;
        }
    }

    private static String toUnixRelative(Path root, Path target) {
        return root.relativize(target).toString().replace('\\', '/');
    }
}
