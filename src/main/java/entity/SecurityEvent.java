package entity;

import java.time.LocalDateTime;

/** One log event from a firewall / server / endpoint. Maps to the SecurityEvent table. */
public class SecurityEvent {

    private long eventId;
    private int sourceId;
    private String eventType;
    private Severity severity;
    private String rawMessage;
    private LocalDateTime occurredAt;

    public SecurityEvent() {
    }

    public SecurityEvent(long eventId, int sourceId, String eventType, Severity severity,
                         String rawMessage, LocalDateTime occurredAt) {
        setEventId(eventId);
        setSourceId(sourceId);
        setEventType(eventType);
        setSeverity(severity);
        setRawMessage(rawMessage);
        setOccurredAt(occurredAt);
    }

    public boolean isOfType(String type) {
        return eventType != null && eventType.equalsIgnoreCase(type);
    }

    public long getEventId() {
        return eventId;
    }

    public void setEventId(long eventId) {
        if (eventId < 0) {
            throw new IllegalArgumentException("EventID must not be negative");
        }
        this.eventId = eventId;
    }

    public int getSourceId() {
        return sourceId;
    }

    public void setSourceId(int sourceId) {
        this.sourceId = Checks.requirePositive(sourceId, "SourceID");
    }

    public String getEventType() {
        return eventType;
    }

    public void setEventType(String eventType) {
        this.eventType = Checks.eventType(eventType, "EventType");
    }

    public Severity getSeverity() {
        return severity;
    }

    public void setSeverity(Severity severity) {
        this.severity = Checks.requireNonNull(severity, "Severity");
    }

    public String getRawMessage() {
        return rawMessage;
    }

    public void setRawMessage(String rawMessage) {
        this.rawMessage = Checks.optionalText(rawMessage, "RawMessage", 500);
    }

    public LocalDateTime getOccurredAt() {
        return occurredAt;
    }

    public void setOccurredAt(LocalDateTime occurredAt) {
        this.occurredAt = Checks.requireNonNull(occurredAt, "OccurredAt");
    }

    @Override
    public String toString() {
        return "SecurityEvent{id=" + eventId + ", source=" + sourceId + ", type=" + eventType
                + ", severity=" + severity + ", at=" + occurredAt + "}";
    }
}
