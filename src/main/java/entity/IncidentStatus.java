package entity;

/** Lifecycle state of an incident. Open = not yet acknowledged by an analyst. */
public enum IncidentStatus {
    OPEN("Open"),
    ASSIGNED("Assigned"),
    CLOSED("Closed");

    private final String label;

    IncidentStatus(String label) {
        this.label = label;
    }

    public String getLabel() {
        return label;
    }

    public static IncidentStatus fromLabel(String text) {
        if (text != null) {
            for (IncidentStatus s : values()) {
                if (s.label.equalsIgnoreCase(text.trim()) || s.name().equalsIgnoreCase(text.trim())) {
                    return s;
                }
            }
        }
        throw new IllegalArgumentException("Unknown incident status '" + text + "' (expected Open, Assigned or Closed)");
    }

    @Override
    public String toString() {
        return label;
    }
}
