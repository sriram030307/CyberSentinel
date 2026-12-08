package entity;

import java.time.Duration;
import java.time.LocalDateTime;

/**
 * An incident raised when a correlation rule fires or a source goes silent. Maps to the Incident table.
 * resolutionNotes is an extension column filled when the incident is closed.
 */
public class Incident {

    private int incidentId;
    private int clientId;
    private int ruleId;
    private Severity severity;
    private LocalDateTime raisedAt;
    private IncidentStatus status = IncidentStatus.OPEN;
    private Integer assignedAnalystId;
    private String resolutionNotes;

    public Incident() {
    }

    public Incident(int incidentId, int clientId, int ruleId, Severity severity, LocalDateTime raisedAt,
                    IncidentStatus status, Integer assignedAnalystId) {
        setIncidentId(incidentId);
        setClientId(clientId);
        setRuleId(ruleId);
        setSeverity(severity);
        setRaisedAt(raisedAt);
        setStatus(status);
        setAssignedAnalystId(assignedAnalystId);
    }

    // ---- domain behaviour -------------------------------------------------

    public boolean isOpen() {
        return status != IncidentStatus.CLOSED;
    }

    /** Open (not yet assigned) means nobody has acknowledged it. */
    public boolean isAcknowledged() {
        return status != IncidentStatus.OPEN;
    }

    public boolean isCritical() {
        return severity == Severity.CRITICAL;
    }

    public Duration unacknowledgedFor(LocalDateTime now) {
        if (isAcknowledged() || raisedAt == null) {
            return Duration.ZERO;
        }
        Duration d = Duration.between(raisedAt, now);
        return d.isNegative() ? Duration.ZERO : d;
    }

    public void assignTo(int analystId) {
        if (status == IncidentStatus.CLOSED) {
            throw new IllegalStateException("Incident " + incidentId + " is closed and cannot be assigned");
        }
        setAssignedAnalystId(analystId);
        this.status = IncidentStatus.ASSIGNED;
    }

    public void close(String notes) {
        if (status == IncidentStatus.CLOSED) {
            throw new IllegalStateException("Incident " + incidentId + " is already closed");
        }
        this.resolutionNotes = Checks.requireText(notes, "Resolution notes", 500);
        this.status = IncidentStatus.CLOSED;
    }

    // ---- getters / setters -----------------------------------------------

    public int getIncidentId() {
        return incidentId;
    }

    public void setIncidentId(int incidentId) {
        this.incidentId = Checks.requireNonNegative(incidentId, "IncidentID");
    }

    public int getClientId() {
        return clientId;
    }

    public void setClientId(int clientId) {
        this.clientId = Checks.requirePositive(clientId, "ClientID");
    }

    public int getRuleId() {
        return ruleId;
    }

    public void setRuleId(int ruleId) {
        this.ruleId = Checks.requirePositive(ruleId, "RuleID");
    }

    public Severity getSeverity() {
        return severity;
    }

    public void setSeverity(Severity severity) {
        this.severity = Checks.requireNonNull(severity, "Severity");
    }

    public LocalDateTime getRaisedAt() {
        return raisedAt;
    }

    public void setRaisedAt(LocalDateTime raisedAt) {
        this.raisedAt = Checks.requireNonNull(raisedAt, "RaisedAt");
    }

    public IncidentStatus getStatus() {
        return status;
    }

    public void setStatus(IncidentStatus status) {
        this.status = Checks.requireNonNull(status, "Status");
    }

    public Integer getAssignedAnalystId() {
        return assignedAnalystId;
    }

    public void setAssignedAnalystId(Integer assignedAnalystId) {
        if (assignedAnalystId != null && assignedAnalystId <= 0) {
            throw new IllegalArgumentException("AssignedAnalystID must be greater than zero");
        }
        this.assignedAnalystId = assignedAnalystId;
    }

    public String getResolutionNotes() {
        return resolutionNotes;
    }

    public void setResolutionNotes(String resolutionNotes) {
        this.resolutionNotes = Checks.optionalText(resolutionNotes, "ResolutionNotes", 500);
    }

    public Incident copy() {
        Incident c = new Incident(incidentId, clientId, ruleId, severity, raisedAt, status, assignedAnalystId);
        c.resolutionNotes = resolutionNotes;
        return c;
    }

    @Override
    public String toString() {
        return "Incident{id=" + incidentId + ", client=" + clientId + ", rule=" + ruleId + ", severity=" + severity
                + ", status=" + status + ", analyst=" + assignedAnalystId + ", raisedAt=" + raisedAt + "}";
    }
}
