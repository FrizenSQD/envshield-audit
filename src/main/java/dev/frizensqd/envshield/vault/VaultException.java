package dev.frizensqd.envshield.vault;

/**
 * Thrown when encrypting, decrypting, or authenticating an {@code .env.vault} envelope fails.
 */
public final class VaultException extends Exception {

    private static final long serialVersionUID = 1L;

    public VaultException(String message) {
        super(message);
    }

    public VaultException(String message, Throwable cause) {
        super(message, cause);
    }
}
