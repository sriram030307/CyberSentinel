package exception;

/** Thrown when an incident ID passed to assign / close / lookup does not exist. */
public class IncidentNotFoundException extends Exception {

    private static final long serialVersionUID = 1L;

    private final int incidentId;

    public IncidentNotFoundException(int incidentId) {
        super("Incident with ID " + incidentId + " does not exist");
        this.incidentId = incidentId;
    }

    public int getIncidentId() {
        return incidentId;
    }
}
