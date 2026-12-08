package exception;

/**
 * Wraps a lower-level database error (SQLException, missing settings file) without losing it:
 * the original error is kept as the cause.
 */
public class DatabaseException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public DatabaseException(String message, Throwable cause) {
        super(message, cause);
    }
}
