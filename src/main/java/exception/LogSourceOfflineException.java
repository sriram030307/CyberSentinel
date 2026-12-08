package exception;

/** Thrown when correlation is evaluated for a source the silent-source sweep has marked Offline. */
public class LogSourceOfflineException extends Exception {

    private static final long serialVersionUID = 1L;

    private final int sourceId;

    public LogSourceOfflineException(int sourceId, String sourceName) {
        super("Log source " + sourceId + " (" + sourceName + ") is offline; correlation cannot be evaluated");
        this.sourceId = sourceId;
    }

    public int getSourceId() {
        return sourceId;
    }
}
