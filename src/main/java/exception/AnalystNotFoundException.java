package exception;

/** Thrown when an incident is assigned to an analyst ID that does not exist. */
public class AnalystNotFoundException extends Exception {

    private static final long serialVersionUID = 1L;

    private final int analystId;

    public AnalystNotFoundException(int analystId) {
        super("Analyst with ID " + analystId + " does not exist");
        this.analystId = analystId;
    }

    public int getAnalystId() {
        return analystId;
    }
}
