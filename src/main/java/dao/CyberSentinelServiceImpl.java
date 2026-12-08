package dao;

import entity.Analyst;
import entity.Client;
import entity.CorrelationRule;
import entity.Incident;
import entity.IncidentStatus;
import entity.LogSource;
import entity.SecurityEvent;
import entity.Severity;
import entity.SourceStatus;
import exception.AnalystNotFoundException;
import exception.DatabaseException;
import exception.IncidentNotFoundException;
import exception.LogSourceNotFoundException;
import exception.LogSourceOfflineException;
import util.DBConnection;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;

/**
 * JDBC implementation of {@link ICyberSentinelService} against MySQL.
 *
 * <ul>
 *   <li>Every statement is a parameterised {@link PreparedStatement} (no string-built SQL).</li>
 *   <li>Events are buffered and written with addBatch/executeBatch inside one transaction per flush.</li>
 *   <li>Marking a source offline and raising its "went silent" incident is one transaction.</li>
 *   <li>The case study mandates one static connection; JDBC connections are not safe for concurrent
 *       transactions, so every use of it is serialised with a lock.</li>
 * </ul>
 */
public class CyberSentinelServiceImpl implements ICyberSentinelService {

    private static Connection connection;

    private static final String SOURCE_COLUMNS = "SourceID, ClientID, SourceName, SourceType, Status, StatusReason";
    private static final String INCIDENT_COLUMNS =
            "IncidentID, ClientID, RuleID, Severity, RaisedAt, Status, AssignedAnalystID, ResolutionNotes";
    private static final String INSERT_EVENT =
            "INSERT INTO SecurityEvent (SourceID, EventType, Severity, RawMessage, OccurredAt) VALUES (?, ?, ?, ?, ?)";
    private static final String INSERT_INCIDENT =
            "INSERT INTO Incident (ClientID, RuleID, Severity, RaisedAt, Status) VALUES (?, ?, ?, ?, ?)";

    private final ReentrantLock dbLock = new ReentrantLock();
    private final Object bufferLock = new Object();
    private List<SecurityEvent> eventBuffer = new ArrayList<>();
    private final int batchSize;
    private final Set<Integer> knownSources = ConcurrentHashMap.newKeySet();
    private final List<Consumer<Incident>> listeners = new CopyOnWriteArrayList<>();

    public CyberSentinelServiceImpl() {
        this(500);
    }

    public CyberSentinelServiceImpl(int batchSize) {
        connection = DBConnection.getConnection();
        this.batchSize = batchSize;
        getAllLogSources().forEach(s -> knownSources.add(s.getSourceId()));
    }

    // =====================================================================
    // The 8 contract methods
    // =====================================================================

    @Override
    public LogSource registerLogSource(LogSource source) {
        if (source == null) {
            throw new IllegalArgumentException("Log source must not be null");
        }
        dbLock.lock();
        try {
            if (!exists("SELECT 1 FROM Client WHERE ClientID = ?", source.getClientId())) {
                throw new IllegalArgumentException("Client with ID " + source.getClientId() + " does not exist");
            }
            String sql = "INSERT INTO LogSource (ClientID, SourceName, SourceType, Status, StatusReason) VALUES (?, ?, ?, ?, ?)";
            try (PreparedStatement ps = connection.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
                ps.setInt(1, source.getClientId());
                ps.setString(2, source.getSourceName());
                ps.setString(3, source.getSourceType());
                ps.setString(4, source.getStatus().getLabel());
                ps.setString(5, source.getStatusReason());
                ps.executeUpdate();
                LogSource stored = source.copy();
                stored.setSourceId(generatedKey(ps));
                knownSources.add(stored.getSourceId());
                return stored;
            }
        } catch (SQLException e) {
            throw new DatabaseException("Failed to register log source: " + e.getMessage(), e);
        } finally {
            dbLock.unlock();
        }
    }

    @Override
    public CorrelationRule updateCorrelationRule(CorrelationRule rule) {
        if (rule == null) {
            throw new IllegalArgumentException("Rule must not be null");
        }
        dbLock.lock();
        try {
            if (rule.getRuleId() == 0) {
                String sql = "INSERT INTO CorrelationRule (RuleName, PatternDescription, WindowSeconds, Active) VALUES (?, ?, ?, ?)";
                try (PreparedStatement ps = connection.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
                    bindRule(ps, rule);
                    ps.executeUpdate();
                    rule.setRuleId(generatedKey(ps));
                }
            } else {
                String sql = "UPDATE CorrelationRule SET RuleName = ?, PatternDescription = ?, WindowSeconds = ?, Active = ? WHERE RuleID = ?";
                try (PreparedStatement ps = connection.prepareStatement(sql)) {
                    bindRule(ps, rule);
                    ps.setInt(5, rule.getRuleId());
                    if (ps.executeUpdate() == 0) {
                        throw new IllegalArgumentException("Rule with ID " + rule.getRuleId() + " does not exist");
                    }
                }
            }
            return rule;
        } catch (SQLException e) {
            throw new DatabaseException("Failed to save correlation rule: " + e.getMessage(), e);
        } finally {
            dbLock.unlock();
        }
    }

    @Override
    public SecurityEvent ingestEvent(int sourceId, String eventType, Severity severity, String rawMessage,
                                     LocalDateTime occurredAt) throws LogSourceNotFoundException {
        if (!knownSources.contains(sourceId)) {
            getLogSource(sourceId);                     // throws LogSourceNotFoundException
            knownSources.add(sourceId);
        }
        SecurityEvent event = new SecurityEvent(0, sourceId, eventType, severity, rawMessage, occurredAt);
        boolean full;
        synchronized (bufferLock) {
            eventBuffer.add(event);
            full = eventBuffer.size() >= batchSize;
        }
        if (full) {
            flushEvents();
        }
        return event;
    }

    @Override
    public List<Incident> evaluateCorrelation(int sourceId) throws LogSourceNotFoundException, LogSourceOfflineException {
        flushEvents();                                  // make sure buffered events are visible
        LogSource source = getLogSource(sourceId);
        if (source.isOffline()) {
            throw new LogSourceOfflineException(sourceId, source.getSourceName());
        }
        List<CorrelationRule> active = getAllCorrelationRules().stream()
                .filter(CorrelationRule::isActive).filter(CorrelationRule::evaluatesEventStream).toList();
        if (active.isEmpty() || !source.canRaiseIncidents()) {
            return List.of();
        }
        int widest = active.stream().mapToInt(CorrelationRule::getWindowSeconds).max().orElse(0);
        List<SecurityEvent> window = recentWindow(sourceId, widest);
        if (window.isEmpty()) {
            return List.of();
        }
        Severity severity = window.stream().map(SecurityEvent::getSeverity).max(Comparator.naturalOrder()).orElse(Severity.LOW);
        List<Incident> raised = new ArrayList<>();
        for (CorrelationRule rule : active) {
            if (rule.matches(window)) {
                raised.add(raiseIncident(source.getClientId(), rule.getRuleId(), severity));
            }
        }
        return raised;
    }

    @Override
    public Incident raiseIncident(int clientId, int ruleId, Severity severity) {
        Incident incident;
        dbLock.lock();
        try (PreparedStatement ps = connection.prepareStatement(INSERT_INCIDENT, Statement.RETURN_GENERATED_KEYS)) {
            LocalDateTime now = LocalDateTime.now();
            ps.setInt(1, clientId);
            ps.setInt(2, ruleId);
            ps.setString(3, severity.getLabel());
            ps.setTimestamp(4, Timestamp.valueOf(now));
            ps.setString(5, IncidentStatus.OPEN.getLabel());
            ps.executeUpdate();
            incident = new Incident(generatedKey(ps), clientId, ruleId, severity, now, IncidentStatus.OPEN, null);
        } catch (SQLException e) {
            throw new DatabaseException("Failed to raise incident for client " + clientId + ", rule " + ruleId
                    + ": " + e.getMessage(), e);
        } finally {
            dbLock.unlock();
        }
        notifyListeners(incident);                      // route to on-call outside the lock
        return incident;
    }

    @Override
    public Incident assignIncident(int incidentId, int analystId) throws IncidentNotFoundException, AnalystNotFoundException {
        dbLock.lock();
        try {
            Incident incident = getIncident(incidentId);
            if (!exists("SELECT 1 FROM Analyst WHERE AnalystID = ?", analystId)) {
                throw new AnalystNotFoundException(analystId);
            }
            incident.assignTo(analystId);               // domain rule: a closed incident cannot be assigned
            try (PreparedStatement ps = connection.prepareStatement(
                    "UPDATE Incident SET AssignedAnalystID = ?, Status = ? WHERE IncidentID = ?")) {
                ps.setInt(1, analystId);
                ps.setString(2, incident.getStatus().getLabel());
                ps.setInt(3, incidentId);
                ps.executeUpdate();
            }
            return incident;
        } catch (SQLException e) {
            throw new DatabaseException("Failed to assign incident " + incidentId + ": " + e.getMessage(), e);
        } finally {
            dbLock.unlock();
        }
    }

    @Override
    public Incident closeIncident(int incidentId, String resolutionNotes) throws IncidentNotFoundException {
        dbLock.lock();
        try {
            Incident incident = getIncident(incidentId);
            incident.close(resolutionNotes);            // domain rule: cannot close twice, notes required
            try (PreparedStatement ps = connection.prepareStatement(
                    "UPDATE Incident SET Status = ?, ResolutionNotes = ? WHERE IncidentID = ?")) {
                ps.setString(1, incident.getStatus().getLabel());
                ps.setString(2, incident.getResolutionNotes());
                ps.setInt(3, incidentId);
                ps.executeUpdate();
            }
            return incident;
        } catch (SQLException e) {
            throw new DatabaseException("Failed to close incident " + incidentId + ": " + e.getMessage(), e);
        } finally {
            dbLock.unlock();
        }
    }

    @Override
    public LogSource suppressLogSource(int sourceId, String reason) throws LogSourceNotFoundException {
        dbLock.lock();
        try {
            LogSource source = getLogSource(sourceId);
            source.suppress(reason);
            updateSourceStatus(source);
            return source;
        } catch (SQLException e) {
            throw new DatabaseException("Failed to suppress log source " + sourceId + ": " + e.getMessage(), e);
        } finally {
            dbLock.unlock();
        }
    }

    // =====================================================================
    // Supporting operations
    // =====================================================================

    /** Writes the buffered events with one parameterised batch inside a transaction. */
    @Override
    public void flushEvents() {
        List<SecurityEvent> batch;
        synchronized (bufferLock) {
            if (eventBuffer.isEmpty()) {
                return;
            }
            batch = eventBuffer;
            eventBuffer = new ArrayList<>(batchSize);
        }
        dbLock.lock();
        try {
            boolean autoCommit = connection.getAutoCommit();
            connection.setAutoCommit(false);
            try (PreparedStatement ps = connection.prepareStatement(INSERT_EVENT)) {
                for (SecurityEvent e : batch) {
                    ps.setInt(1, e.getSourceId());
                    ps.setString(2, e.getEventType());
                    ps.setString(3, e.getSeverity().getLabel());
                    ps.setString(4, e.getRawMessage());
                    ps.setTimestamp(5, Timestamp.valueOf(e.getOccurredAt()));
                    ps.addBatch();
                }
                ps.executeBatch();
                connection.commit();
            } catch (SQLException e) {
                connection.rollback();
                throw e;
            } finally {
                connection.setAutoCommit(autoCommit);
            }
        } catch (SQLException e) {
            throw new DatabaseException("Failed to write a batch of " + batch.size() + " events: " + e.getMessage(), e);
        } finally {
            dbLock.unlock();
        }
    }

    /** Marks the source Offline and raises its "went silent" incident atomically. */
    @Override
    public Incident raiseSilentSourceIncident(int sourceId, int silenceRuleId) throws LogSourceNotFoundException {
        Incident incident;
        dbLock.lock();
        try {
            LogSource source = getLogSource(sourceId);
            boolean autoCommit = connection.getAutoCommit();
            connection.setAutoCommit(false);
            try {
                source.markOffline("No events received - marked offline by the silent-source sweep");
                updateSourceStatus(source);
                LocalDateTime now = LocalDateTime.now();
                try (PreparedStatement ps = connection.prepareStatement(INSERT_INCIDENT, Statement.RETURN_GENERATED_KEYS)) {
                    ps.setInt(1, source.getClientId());
                    ps.setInt(2, silenceRuleId);
                    ps.setString(3, Severity.LOW.getLabel());
                    ps.setTimestamp(4, Timestamp.valueOf(now));
                    ps.setString(5, IncidentStatus.OPEN.getLabel());
                    ps.executeUpdate();
                    incident = new Incident(generatedKey(ps), source.getClientId(), silenceRuleId, Severity.LOW, now,
                            IncidentStatus.OPEN, null);
                }
                connection.commit();
            } catch (SQLException | RuntimeException e) {
                connection.rollback();                  // neither the status change nor the incident is kept
                throw e;
            } finally {
                connection.setAutoCommit(autoCommit);
            }
        } catch (SQLException e) {
            throw new DatabaseException("Failed to raise silent-source incident for source " + sourceId + ": "
                    + e.getMessage(), e);
        } finally {
            dbLock.unlock();
        }
        notifyListeners(incident);
        return incident;
    }

    @Override
    public LogSource reactivateLogSource(int sourceId) throws LogSourceNotFoundException {
        dbLock.lock();
        try {
            LogSource source = getLogSource(sourceId);
            source.activate();
            updateSourceStatus(source);
            return source;
        } catch (SQLException e) {
            throw new DatabaseException("Failed to reactivate log source " + sourceId + ": " + e.getMessage(), e);
        } finally {
            dbLock.unlock();
        }
    }

    @Override
    public void addIncidentListener(Consumer<Incident> listener) {
        listeners.add(listener);
    }

    @Override
    public LogSource getLogSource(int sourceId) throws LogSourceNotFoundException {
        dbLock.lock();
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT " + SOURCE_COLUMNS + " FROM LogSource WHERE SourceID = ?")) {
            ps.setInt(1, sourceId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    throw new LogSourceNotFoundException(sourceId);
                }
                return mapSource(rs);
            }
        } catch (SQLException e) {
            throw new DatabaseException("Failed to read log source " + sourceId + ": " + e.getMessage(), e);
        } finally {
            dbLock.unlock();
        }
    }

    @Override
    public Incident getIncident(int incidentId) throws IncidentNotFoundException {
        dbLock.lock();
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT " + INCIDENT_COLUMNS + " FROM Incident WHERE IncidentID = ?")) {
            ps.setInt(1, incidentId);
            try (ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    throw new IncidentNotFoundException(incidentId);
                }
                return mapIncident(rs);
            }
        } catch (SQLException e) {
            throw new DatabaseException("Failed to read incident " + incidentId + ": " + e.getMessage(), e);
        } finally {
            dbLock.unlock();
        }
    }

    @Override
    public List<Client> getAllClients() {
        return query("SELECT ClientID, CompanyName FROM Client ORDER BY ClientID",
                rs -> new Client(rs.getInt("ClientID"), rs.getString("CompanyName")));
    }

    @Override
    public List<LogSource> getAllLogSources() {
        return query("SELECT " + SOURCE_COLUMNS + " FROM LogSource ORDER BY SourceID", this::mapSource);
    }

    @Override
    public List<Analyst> getAllAnalysts() {
        return query("SELECT AnalystID, FirstName, LastName, Email FROM Analyst ORDER BY AnalystID",
                rs -> new Analyst(rs.getInt("AnalystID"), rs.getString("FirstName"), rs.getString("LastName"),
                        rs.getString("Email")));
    }

    @Override
    public List<CorrelationRule> getAllCorrelationRules() {
        return query("SELECT RuleID, RuleName, PatternDescription, WindowSeconds, Active FROM CorrelationRule ORDER BY RuleID",
                rs -> CorrelationRule.fromDefinition(rs.getInt("RuleID"), rs.getString("RuleName"),
                        rs.getString("PatternDescription"), rs.getInt("WindowSeconds"), rs.getBoolean("Active")));
    }

    @Override
    public List<Incident> getOpenIncidents() {
        return query("SELECT " + INCIDENT_COLUMNS + " FROM Incident WHERE Status <> 'Closed' ORDER BY RaisedAt",
                this::mapIncident);
    }

    // =====================================================================
    // Helpers
    // =====================================================================

    @FunctionalInterface
    private interface RowMapper<T> {
        T map(ResultSet rs) throws SQLException;
    }

    private <T> List<T> query(String sql, RowMapper<T> mapper) {
        dbLock.lock();
        try (PreparedStatement ps = connection.prepareStatement(sql);
             ResultSet rs = ps.executeQuery()) {
            List<T> rows = new ArrayList<>();
            while (rs.next()) {
                rows.add(mapper.map(rs));
            }
            return rows;
        } catch (SQLException e) {
            throw new DatabaseException("Query failed: " + e.getMessage(), e);
        } finally {
            dbLock.unlock();
        }
    }

    /** The source's events from (latest event - window) to its latest event; uses idx_event_source_time. */
    private List<SecurityEvent> recentWindow(int sourceId, int windowSeconds) {
        String sql = "SELECT EventID, SourceID, EventType, Severity, RawMessage, OccurredAt FROM SecurityEvent "
                + "WHERE SourceID = ? AND OccurredAt >= "
                + "(SELECT MAX(OccurredAt) FROM SecurityEvent WHERE SourceID = ?) - INTERVAL ? SECOND "
                + "ORDER BY OccurredAt LIMIT 20000";
        dbLock.lock();
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setInt(1, sourceId);
            ps.setInt(2, sourceId);
            ps.setInt(3, windowSeconds);
            try (ResultSet rs = ps.executeQuery()) {
                List<SecurityEvent> events = new ArrayList<>();
                while (rs.next()) {
                    events.add(new SecurityEvent(rs.getLong("EventID"), rs.getInt("SourceID"), rs.getString("EventType"),
                            Severity.fromLabel(rs.getString("Severity")), rs.getString("RawMessage"),
                            rs.getTimestamp("OccurredAt").toLocalDateTime()));
                }
                return events;
            }
        } catch (SQLException e) {
            throw new DatabaseException("Failed to read events for source " + sourceId + ": " + e.getMessage(), e);
        } finally {
            dbLock.unlock();
        }
    }

    private boolean exists(String sql, int id) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(sql)) {
            ps.setInt(1, id);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    private void updateSourceStatus(LogSource source) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "UPDATE LogSource SET Status = ?, StatusReason = ? WHERE SourceID = ?")) {
            ps.setString(1, source.getStatus().getLabel());
            ps.setString(2, source.getStatusReason());
            ps.setInt(3, source.getSourceId());
            ps.executeUpdate();
        }
    }

    private void bindRule(PreparedStatement ps, CorrelationRule rule) throws SQLException {
        ps.setString(1, rule.getRuleName());
        ps.setString(2, rule.getPatternDescription());
        ps.setInt(3, rule.getWindowSeconds());
        ps.setBoolean(4, rule.isActive());
    }

    private static int generatedKey(PreparedStatement ps) throws SQLException {
        try (ResultSet keys = ps.getGeneratedKeys()) {
            if (!keys.next()) {
                throw new SQLException("No generated key returned");
            }
            return keys.getInt(1);
        }
    }

    private LogSource mapSource(ResultSet rs) throws SQLException {
        LogSource s = new LogSource(rs.getInt("SourceID"), rs.getInt("ClientID"), rs.getString("SourceName"),
                rs.getString("SourceType"), SourceStatus.fromLabel(rs.getString("Status")));
        s.setStatusReason(rs.getString("StatusReason"));
        return s;
    }

    private Incident mapIncident(ResultSet rs) throws SQLException {
        int analyst = rs.getInt("AssignedAnalystID");
        Integer analystId = rs.wasNull() ? null : analyst;
        Incident i = new Incident(rs.getInt("IncidentID"), rs.getInt("ClientID"), rs.getInt("RuleID"),
                Severity.fromLabel(rs.getString("Severity")), rs.getTimestamp("RaisedAt").toLocalDateTime(),
                IncidentStatus.fromLabel(rs.getString("Status")), analystId);
        i.setResolutionNotes(rs.getString("ResolutionNotes"));
        return i;
    }

    private void notifyListeners(Incident incident) {
        for (Consumer<Incident> l : listeners) {
            try {
                l.accept(incident.copy());
            } catch (RuntimeException e) {
                System.err.println("[warn] incident listener failed: " + e.getMessage());
            }
        }
    }
}
