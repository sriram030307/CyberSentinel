package exception;

/** Thrown when an event is ingested for, or a lookup references, a sourceId that does not exist. */
public class LogSourceNotFoundException extends Exception {

    private static final long serialVersionUID = 1L;

    private final int sourceId;

    public LogSourceNotFoundException(int sourceId) {
        super("Log source with ID " + sourceId + " does not exist");
        this.sourceId = sourceId;
    }

    public int getSourceId() {
        return sourceId;
    }
}
