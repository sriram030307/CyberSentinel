package dao;

import entity.Analyst;
import entity.Client;
import entity.CorrelationRule;
import entity.Incident;
import entity.LogSource;
import entity.SecurityEvent;
import entity.Severity;
import exception.AnalystNotFoundException;
import exception.IncidentNotFoundException;
import exception.LogSourceNotFoundException;
import exception.LogSourceOfflineException;

import java.time.LocalDateTime;
import java.util.List;
import java.util.function.Consumer;

/**
 * Service contract for CyberSentinel.
 * Implemented by {@link CyberSentinelServiceImpl} (JDBC / MySQL) and
 * {@link InMemoryCyberSentinelService} (collections only - used before the database is connected and in tests).
 */
public interface ICyberSentinelService {

    // =====================================================================
    // The 8 methods required by the case study (Section 4.2)
    // =====================================================================

    /** Registers a new log source for a client and returns it with its generated SourceID. */
    LogSource registerLogSource(LogSource source);

    /** Adds the rule when RuleID is 0, otherwise updates it. Returns the stored rule. */
    CorrelationRule updateCorrelationRule(CorrelationRule rule);

    /**
     * Persists an incoming security event. Called at very high frequency by the pipeline, so
     * implementations buffer events and write them with a batch statement (see {@link #flushEvents()}).
     */
    SecurityEvent ingestEvent(int sourceId, String eventType, Severity severity, String rawMessage,
                              LocalDateTime occurredAt) throws LogSourceNotFoundException;

    /**
     * Evaluates active rules against the source's recent sliding-window event history and raises an
     * incident for every rule that matches. A suppressed source is evaluated but raises nothing.
     */
    List<Incident> evaluateCorrelation(int sourceId) throws LogSourceNotFoundException, LogSourceOfflineException;

    /** Persists a new Open incident and routes it to on-call (notifies the incident listeners). */
    Incident raiseIncident(int clientId, int ruleId, Severity severity);

    /** Assigns (acknowledges) an incident to an analyst. */
    Incident assignIncident(int incidentId, int analystId) throws IncidentNotFoundException, AnalystNotFoundException;

    /** Closes a resolved incident with resolution notes. */
    Incident closeIncident(int incidentId, String resolutionNotes) throws IncidentNotFoundException;

    /** Temporarily suppresses a noisy or known-benign source from triggering new incidents. */
    LogSource suppressLogSource(int sourceId, String reason) throws LogSourceNotFoundException;

    // =====================================================================
    // Supporting operations used by the pipeline and the console
    // =====================================================================

    /** Writes any buffered events to storage. */
    void flushEvents();

    /**
     * Marks a source Offline AND raises a lower-severity "source went silent" incident in one atomic
     * unit of work (a transaction in the JDBC implementation).
     */
    Incident raiseSilentSourceIncident(int sourceId, int silenceRuleId) throws LogSourceNotFoundException;

    /** Sets an Offline / Suppressed source back to Active. */
    LogSource reactivateLogSource(int sourceId) throws LogSourceNotFoundException;

    /** Registers a callback that is invoked after every incident is persisted (on-call routing). */
    void addIncidentListener(Consumer<Incident> listener);

    LogSource getLogSource(int sourceId) throws LogSourceNotFoundException;

    Incident getIncident(int incidentId) throws IncidentNotFoundException;

    List<Client> getAllClients();

    List<LogSource> getAllLogSources();

    List<Analyst> getAllAnalysts();

    List<CorrelationRule> getAllCorrelationRules();

    List<Incident> getOpenIncidents();
}
