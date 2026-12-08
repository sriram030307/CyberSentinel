package entity;

/**
 * A firewall, server or endpoint that ships events. Maps to the LogSource table.
 * statusReason is an extension column holding the suppression / offline reason.
 */
public class LogSource {

    private int sourceId;
    private int clientId;
    private String sourceName;
    private String sourceType;
    private SourceStatus status = SourceStatus.ACTIVE;
    private String statusReason;

    public LogSource() {
    }

    public LogSource(int sourceId, int clientId, String sourceName, String sourceType, SourceStatus status) {
        setSourceId(sourceId);
        setClientId(clientId);
        setSourceName(sourceName);
        setSourceType(sourceType);
        setStatus(status);
    }

    // ---- domain behaviour -------------------------------------------------

    /** Only an Active source may trigger new incidents. */
    public boolean canRaiseIncidents() {
        return status == SourceStatus.ACTIVE;
    }

    public boolean isOffline() {
        return status == SourceStatus.OFFLINE;
    }

    public void suppress(String reason) {
        this.status = SourceStatus.SUPPRESSED;
        setStatusReason(Checks.requireText(reason, "Suppression reason", 200));
    }

    public void markOffline(String reason) {
        this.status = SourceStatus.OFFLINE;
        setStatusReason(reason);
    }

    public void activate() {
        this.status = SourceStatus.ACTIVE;
        this.statusReason = null;
    }

    // ---- getters / setters -----------------------------------------------

    public int getSourceId() {
        return sourceId;
    }

    public void setSourceId(int sourceId) {
        this.sourceId = Checks.requireNonNegative(sourceId, "SourceID");
    }

    public int getClientId() {
        return clientId;
    }

    public void setClientId(int clientId) {
        this.clientId = Checks.requirePositive(clientId, "ClientID");
    }

    public String getSourceName() {
        return sourceName;
    }

    public void setSourceName(String sourceName) {
        this.sourceName = Checks.requireText(sourceName, "SourceName", 100);
    }

    public String getSourceType() {
        return sourceType;
    }

    public void setSourceType(String sourceType) {
        this.sourceType = Checks.requireText(sourceType, "SourceType", 30);
    }

    public SourceStatus getStatus() {
        return status;
    }

    public void setStatus(SourceStatus status) {
        this.status = Checks.requireNonNull(status, "Status");
    }

    public String getStatusReason() {
        return statusReason;
    }

    public void setStatusReason(String statusReason) {
        this.statusReason = Checks.optionalText(statusReason, "StatusReason", 200);
    }

    /** Copy used by the pipeline so threads never share a mutable instance. */
    public LogSource copy() {
        LogSource c = new LogSource(sourceId, clientId, sourceName, sourceType, status);
        c.statusReason = statusReason;
        return c;
    }

    @Override
    public String toString() {
        return "LogSource{id=" + sourceId + ", client=" + clientId + ", name='" + sourceName + "', type=" + sourceType
                + ", status=" + status + (statusReason == null ? "" : ", reason='" + statusReason + "'") + "}";
    }
}
