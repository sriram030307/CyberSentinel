package entity;

/** Lifecycle state of a log source. Stored in LogSource.Status by its label. */
public enum SourceStatus {
    ACTIVE("Active"),
    OFFLINE("Offline"),
    SUPPRESSED("Suppressed");

    private final String label;

    SourceStatus(String label) {
        this.label = label;
    }

    public String getLabel() {
        return label;
    }

    public static SourceStatus fromLabel(String text) {
        if (text != null) {
            for (SourceStatus s : values()) {
                if (s.label.equalsIgnoreCase(text.trim()) || s.name().equalsIgnoreCase(text.trim())) {
                    return s;
                }
            }
        }
        throw new IllegalArgumentException("Unknown source status '" + text + "' (expected Active, Offline or Suppressed)");
    }

    @Override
    public String toString() {
        return label;
    }
}
