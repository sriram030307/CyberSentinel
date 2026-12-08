package entity;

/** Severity shared by security events and incidents. Stored in the database by its label. */
public enum Severity {
    LOW("Low"),
    MEDIUM("Medium"),
    HIGH("High"),
    CRITICAL("Critical");

    private final String label;

    Severity(String label) {
        this.label = label;
    }

    public String getLabel() {
        return label;
    }

    public static Severity fromLabel(String text) {
        if (text != null) {
            for (Severity s : values()) {
                if (s.label.equalsIgnoreCase(text.trim()) || s.name().equalsIgnoreCase(text.trim())) {
                    return s;
                }
            }
        }
        throw new IllegalArgumentException("Unknown severity '" + text + "' (expected Low, Medium, High or Critical)");
    }

    @Override
    public String toString() {
        return label;
    }
}
