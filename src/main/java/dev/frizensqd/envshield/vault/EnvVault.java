package dev.frizensqd.envshield.vault;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;

/**
 * Authenticated encryption and decryption for {@code .env} files using
 * PBKDF2WithHmacSHA256 (200,000 iterations) and AES-256-GCM (128-bit tag).
 *
 * <p>Encrypted output is encoded in a clean, versioned, human-identifiable Base64 envelope:
 * <pre>{@code
 * ENVSHIELD_VAULT_V1
 * <Base64 binary payload wrapped at 76 columns>
 * }</pre>
 * Header bytes, iteration count, salt, and IV are bound as GCM Additional Authenticated Data (AAD)
 * to guarantee tamper detection across the entire envelope.
 */
public final class EnvVault {

    public static final String HEADER = "ENVSHIELD_VAULT_V1";
    public static final byte FORMAT_VERSION = 0x01;
    public static final String KDF_ALGORITHM = "PBKDF2WithHmacSHA256";
    public static final String CIPHER_ALGORITHM = "AES/GCM/NoPadding";
    public static final int DEFAULT_PBKDF2_ITERATIONS = 200_000;
    public static final int MIN_PBKDF2_ITERATIONS = 10_000;
    public static final int MAX_PBKDF2_ITERATIONS = 2_000_000;
    public static final int SALT_LENGTH_BYTES = 16;
    public static final int IV_LENGTH_BYTES = 12;
    public static final int KEY_LENGTH_BITS = 256;
    public static final int GCM_TAG_BITS = 128;
    private static final int GCM_TAG_BYTES = GCM_TAG_BITS / 8;
    private static final int HEADER_META_BYTES = 1 + 4 + 1 + 1; // version + iterations + saltLen + ivLen
    private static final int BASE64_LINE_WIDTH = 76;

    private final SecureRandom secureRandom;
    private final int iterations;

    public EnvVault() {
        this(DEFAULT_PBKDF2_ITERATIONS);
    }

    public EnvVault(int iterations) {
        if (iterations < MIN_PBKDF2_ITERATIONS || iterations > MAX_PBKDF2_ITERATIONS) {
            throw new IllegalArgumentException(
                    "PBKDF2 iterations must be between " + MIN_PBKDF2_ITERATIONS
                            + " and " + MAX_PBKDF2_ITERATIONS);
        }
        this.secureRandom = new SecureRandom();
        this.iterations = iterations;
    }

    public int iterations() {
        return iterations;
    }

    /**
     * Encrypts UTF-8 plaintext into an authenticated {@code ENVSHIELD_VAULT_V1} envelope.
     */
    public String sealString(String plaintext, char[] passphrase) throws VaultException {
        Objects.requireNonNull(plaintext, "plaintext");
        validatePassphrase(passphrase);

        byte[] salt = new byte[SALT_LENGTH_BYTES];
        byte[] iv = new byte[IV_LENGTH_BYTES];
        secureRandom.nextBytes(salt);
        secureRandom.nextBytes(iv);

        byte[] plaintextBytes = plaintext.getBytes(StandardCharsets.UTF_8);
        byte[] keyBytes = null;
        try {
            keyBytes = deriveKeyBytes(passphrase, salt, iterations);
            SecretKey key = new SecretKeySpec(keyBytes, "AES");

            byte[] aad = buildAad(FORMAT_VERSION, iterations, salt, iv);
            Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM);
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(aad);
            byte[] ciphertext = cipher.doFinal(plaintextBytes);

            ByteBuffer packet = ByteBuffer.allocate(
                    HEADER_META_BYTES + salt.length + iv.length + ciphertext.length);
            packet.put(FORMAT_VERSION);
            packet.putInt(iterations);
            packet.put((byte) salt.length);
            packet.put((byte) iv.length);
            packet.put(salt);
            packet.put(iv);
            packet.put(ciphertext);

            String encoded = Base64.getEncoder().encodeToString(packet.array());
            return HEADER + "\n" + wrapLines(encoded, BASE64_LINE_WIDTH) + "\n";
        } catch (GeneralSecurityException e) {
            throw new VaultException("Failed to encrypt vault payload: " + e.getMessage(), e);
        } finally {
            Arrays.fill(plaintextBytes, (byte) 0);
            if (keyBytes != null) {
                Arrays.fill(keyBytes, (byte) 0);
            }
        }
    }

    /**
     * Authenticates and decrypts an {@code ENVSHIELD_VAULT_V1} envelope back into UTF-8 plaintext.
     */
    public String unsealString(String vaultEnvelope, char[] passphrase) throws VaultException {
        Objects.requireNonNull(vaultEnvelope, "vaultEnvelope");
        validatePassphrase(passphrase);

        String normalized = vaultEnvelope.strip();
        if (normalized.isEmpty()) {
            throw new VaultException("Vault file is empty");
        }

        int firstNewline = normalized.indexOf('\n');
        if (firstNewline < 0) {
            throw new VaultException("Invalid vault format: missing payload after header");
        }

        String headerLine = normalized.substring(0, firstNewline).trim();
        if (!HEADER.equals(headerLine)) {
            throw new VaultException(
                    "Unsupported or corrupted vault header (expected '" + HEADER + "')");
        }

        String base64Body = normalized.substring(firstNewline + 1).replaceAll("\\s+", "");
        if (base64Body.isEmpty()) {
            throw new VaultException("Invalid vault format: empty Base64 payload");
        }

        byte[] packetBytes;
        try {
            packetBytes = Base64.getDecoder().decode(base64Body);
        } catch (IllegalArgumentException e) {
            throw new VaultException("Corrupted vault Base64 payload: " + e.getMessage(), e);
        }

        if (packetBytes.length < HEADER_META_BYTES + SALT_LENGTH_BYTES + IV_LENGTH_BYTES + GCM_TAG_BYTES) {
            throw new VaultException("Corrupted vault payload: truncated envelope");
        }

        ByteBuffer buffer = ByteBuffer.wrap(packetBytes);
        byte version = buffer.get();
        if (version != FORMAT_VERSION) {
            throw new VaultException("Unsupported vault binary version: " + version);
        }

        int envelopeIterations = buffer.getInt();
        if (envelopeIterations < MIN_PBKDF2_ITERATIONS || envelopeIterations > MAX_PBKDF2_ITERATIONS) {
            throw new VaultException("Invalid PBKDF2 iteration count in vault envelope: " + envelopeIterations);
        }

        int saltLen = Byte.toUnsignedInt(buffer.get());
        int ivLen = Byte.toUnsignedInt(buffer.get());
        if (saltLen != SALT_LENGTH_BYTES || ivLen != IV_LENGTH_BYTES) {
            throw new VaultException("Invalid salt or IV length in vault envelope");
        }
        if (buffer.remaining() < saltLen + ivLen + GCM_TAG_BYTES) {
            throw new VaultException("Corrupted vault payload: missing ciphertext or authentication tag");
        }

        byte[] salt = new byte[saltLen];
        byte[] iv = new byte[ivLen];
        buffer.get(salt);
        buffer.get(iv);

        byte[] ciphertext = new byte[buffer.remaining()];
        buffer.get(ciphertext);

        byte[] keyBytes = null;
        byte[] decrypted = null;
        try {
            keyBytes = deriveKeyBytes(passphrase, salt, envelopeIterations);
            SecretKey key = new SecretKeySpec(keyBytes, "AES");

            byte[] aad = buildAad(version, envelopeIterations, salt, iv);
            Cipher cipher = Cipher.getInstance(CIPHER_ALGORITHM);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(aad);
            decrypted = cipher.doFinal(ciphertext);
            return new String(decrypted, StandardCharsets.UTF_8);
        } catch (AEADBadTagException e) {
            throw new VaultException(
                    "Authentication failed: wrong passphrase or tampered vault data", e);
        } catch (GeneralSecurityException e) {
            throw new VaultException("Failed to decrypt vault payload: " + e.getMessage(), e);
        } finally {
            if (keyBytes != null) {
                Arrays.fill(keyBytes, (byte) 0);
            }
            if (decrypted != null) {
                Arrays.fill(decrypted, (byte) 0);
            }
        }
    }

    /**
     * Encrypts {@code inputEnv} and writes the resulting {@code .env.vault} file to {@code outputVault}.
     */
    public void sealFile(Path inputEnv, Path outputVault, char[] passphrase) throws IOException, VaultException {
        Objects.requireNonNull(inputEnv, "inputEnv");
        Objects.requireNonNull(outputVault, "outputVault");
        if (!Files.isRegularFile(inputEnv)) {
            throw new IOException("Input .env file does not exist: " + inputEnv);
        }
        String plaintext = Files.readString(inputEnv, StandardCharsets.UTF_8);
        String sealed = sealString(plaintext, passphrase);
        Path parent = outputVault.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Files.writeString(outputVault, sealed, StandardCharsets.UTF_8);
    }

    /**
     * Decrypts {@code inputVault} and writes the recovered plaintext to {@code outputEnv}.
     */
    public void unsealFile(Path inputVault, Path outputEnv, char[] passphrase) throws IOException, VaultException {
        Objects.requireNonNull(inputVault, "inputVault");
        Objects.requireNonNull(outputEnv, "outputEnv");
        if (!Files.isRegularFile(inputVault)) {
            throw new IOException("Input vault file does not exist: " + inputVault);
        }
        String envelope = Files.readString(inputVault, StandardCharsets.UTF_8);
        String plaintext = unsealString(envelope, passphrase);
        Path parent = outputEnv.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Files.writeString(outputEnv, plaintext, StandardCharsets.UTF_8);
    }

    private static byte[] deriveKeyBytes(char[] passphrase, byte[] salt, int iterations)
            throws GeneralSecurityException {
        char[] copy = Arrays.copyOf(passphrase, passphrase.length);
        PBEKeySpec spec = new PBEKeySpec(copy, salt, iterations, KEY_LENGTH_BITS);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(KDF_ALGORITHM);
            return factory.generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
            Arrays.fill(copy, '\0');
        }
    }

    private static byte[] buildAad(byte version, int iterations, byte[] salt, byte[] iv) {
        byte[] headerBytes = HEADER.getBytes(StandardCharsets.UTF_8);
        ByteBuffer aad = ByteBuffer.allocate(
                headerBytes.length + HEADER_META_BYTES + salt.length + iv.length);
        aad.put(headerBytes);
        aad.put(version);
        aad.putInt(iterations);
        aad.put((byte) salt.length);
        aad.put((byte) iv.length);
        aad.put(salt);
        aad.put(iv);
        return aad.array();
    }

    private static void validatePassphrase(char[] passphrase) throws VaultException {
        if (passphrase == null || passphrase.length == 0) {
            throw new VaultException("Passphrase must not be empty");
        }
    }

    private static String wrapLines(String text, int width) {
        StringBuilder sb = new StringBuilder(text.length() + (text.length() / width) + 2);
        int len = text.length();
        for (int i = 0; i < len; i += width) {
            if (i > 0) {
                sb.append('\n');
            }
            sb.append(text, i, Math.min(len, i + width));
        }
        return sb.toString();
    }
}
