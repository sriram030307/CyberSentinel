package dao;

import entity.Analyst;
import entity.Client;
import entity.CorrelationRule;
import entity.Incident;
import entity.IncidentStatus;
import entity.LogSource;
import entity.SecurityEvent;
import entity.SequenceRule;
import entity.Severity;
import entity.SilenceRule;
import entity.SourceStatus;
import entity.ThresholdRule;
import exception.AnalystNotFoundException;
import exception.IncidentNotFoundException;
import exception.LogSourceNotFoundException;
import exception.LogSourceOfflineException;

import java.time.Clock;
import java.time.LocalDateTime;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * Collection-backed implementation of {@link ICyberSentinelService} (Sprint 3, S3-T6).
 * Runs the same service rules as the JDBC implementation so the pipeline works before the database is
 * connected, and lets the tests run without a database. Thread-safe.
 */
public class InMemoryCyberSentinelService implements ICyberSentinelService {

    /** Events kept per source; older ones are dropped (the database keeps everything). */
    private static final int MAX_EVENTS_PER_SOURCE = 5_000;

    private final Map<Integer, Client> clients = new ConcurrentHashMap<>();
    private final Map<Integer, LogSource> sources = new ConcurrentHashMap<>();
    private final Map<Integer, Analyst> analysts = new ConcurrentHashMap<>();
    private final Map<Integer, CorrelationRule> rules = new ConcurrentHashMap<>();
    private final Map<Integer, Incident> incidents = new ConcurrentHashMap<>();
    private final Map<Integer, Deque<SecurityEvent>> eventsBySource = new ConcurrentHashMap<>();
    private final List<Consumer<Incident>> listeners = new CopyOnWriteArrayList<>();

    private final AtomicInteger clientIds = new AtomicInteger();
    private final AtomicInteger sourceIds = new AtomicInteger();
    private final AtomicInteger analystIds = new AtomicInteger();
    private final AtomicInteger ruleIds = new AtomicInteger();
    private final AtomicInteger incidentIds = new AtomicInteger();
    private final AtomicLong eventIds = new AtomicLong();
    private final AtomicLong totalEvents = new AtomicLong();
    private final Clock clock;

    public InMemoryCyberSentinelService() {
        this(Clock.systemDefaultZone());
    }

    public InMemoryCyberSentinelService(Clock clock) {
        this.clock = clock;
    }

    // ---- seeding helpers (not part of the service contract) ---------------

    public Client addClient(String companyName) {
        Client c = new Client(clientIds.incrementAndGet(), companyName);
        clients.put(c.getClientId(), c);
        return c;
    }

    public Analyst addAnalyst(String firstName, String lastName, String email) {
        Analyst a = new Analyst(analystIds.incrementAndGet(), firstName, lastName, email);
        analysts.put(a.getAnalystId(), a);
        return a;
    }

    public long getStoredEventCount() {
        return totalEvents.get();
    }

    /** Same clients, sources, analysts and rules as sql/02_sample_data.sql (events and incidents excluded). */
    public static InMemoryCyberSentinelService withSampleData() {
        InMemoryCyberSentinelService s = new InMemoryCyberSentinelService();
        String[] names = {"Northwind Logistics", "Kaveri Fintech", "Bluepeak Healthcare", "Orion Retail Group",
                "Meridian Insurance", "Sahyadri Pharma", "Coastal Freight Lines", "Vertex Manufacturing",
                "Lumen EduTech", "Harbor Energy"};
        String[][] types = {{"Firewall", "fw"}, {"Server", "srv"}, {"Endpoint", "ep"}, {"Server", "db"}, {"Firewall", "vpn"}};
        for (String n : names) {
            s.addClient(n);
        }
        for (int i = 1; i <= 20; i++) {
            int clientId = (i + 1) / 2;
            String[] t = types[(i - 1) % types.length];
            String prefix = names[clientId - 1].split(" ")[0].toLowerCase();
            s.registerLogSource(new LogSource(0, clientId, "%s-%s-%02d".formatted(prefix, t[1], i), t[0], SourceStatus.ACTIVE));
        }
        String[][] people = {{"Arjun", "Mehta"}, {"Priya", "Raman"}, {"Karthik", "Iyer"}, {"Sneha", "Kulkarni"},
                {"Rahul", "Nair"}, {"Divya", "Menon"}, {"Vikram", "Rao"}, {"Ananya", "Das"}, {"Rohan", "Pillai"},
                {"Meera", "Joshi"}};
        for (String[] p : people) {
            s.addAnalyst(p[0], p[1], (p[0] + "." + p[1] + "@aegiscyber.com").toLowerCase());
        }
        for (CorrelationRule r : sampleRules()) {
            s.updateCorrelationRule(r);
        }
        return s;
    }

    public static List<CorrelationRule> sampleRules() {
        return List.of(
                new ThresholdRule(0, "Brute Force Login", 60, true, "LOGIN_FAILED", 5),
                new SequenceRule(0, "Credential Compromise Chain", 120, true, List.of("LOGIN_FAILED", "LOGIN_SUCCESS", "PRIV_ESCALATION")),
                new SequenceRule(0, "Recon to Exploit", 300, true, List.of("PORT_SCAN", "EXPLOIT_ATTEMPT", "SHELL_SPAWN")),
                new ThresholdRule(0, "Malware Beaconing", 60, true, "C2_BEACON", 10),
                new SequenceRule(0, "Data Exfiltration Chain", 600, true, List.of("SENSITIVE_FILE_ACCESS", "ARCHIVE_CREATED", "LARGE_UPLOAD")),
                new SequenceRule(0, "Ransomware Precursor", 120, true, List.of("SHADOW_COPY_DELETE", "MASS_FILE_RENAME")),
                new SequenceRule(0, "Lateral Movement", 180, true, List.of("REMOTE_LOGIN", "PSEXEC_EXEC", "NEW_SERVICE_INSTALLED")),
                new ThresholdRule(0, "Firewall Deny Flood", 10, true, "FW_DENY", 50),
                new ThresholdRule(0, "Account Lockout Storm", 300, false, "ACCOUNT_LOCKED", 3),
                new ThresholdRule(0, "Malware Detection Burst", 120, true, "MALWARE_DETECTED", 3),
                new SilenceRule(0, "Log Source Silent", 300, true));
    }

    // ---- the 8 contract methods --------------------------------------------

    @Override
    public LogSource registerLogSource(LogSource source) {
        if (source == null) {
            throw new IllegalArgumentException("Log source must not be null");
        }
        if (!clients.containsKey(source.getClientId())) {
            throw new IllegalArgumentException("Client with ID " + source.getClientId() + " does not exist");
        }
        LogSource stored = source.copy();
        stored.setSourceId(sourceIds.incrementAndGet());
        sources.put(stored.getSourceId(), stored);
        eventsBySource.put(stored.getSourceId(), new ArrayDeque<>());
        return stored.copy();
    }

    @Override
    public CorrelationRule updateCorrelationRule(CorrelationRule rule) {
        if (rule == null) {
            throw new IllegalArgumentException("Rule must not be null");
        }
        if (rule.getRuleId() == 0) {
            rule.setRuleId(ruleIds.incrementAndGet());
        } else if (!rules.containsKey(rule.getRuleId())) {
            throw new IllegalArgumentException("Rule with ID " + rule.getRuleId() + " does not exist");
        }
        rules.put(rule.getRuleId(), rule);
        return rule;
    }

    @Override
    public SecurityEvent ingestEvent(int sourceId, String eventType, Severity severity, String rawMessage,
                                     LocalDateTime occurredAt) throws LogSourceNotFoundException {
        Deque<SecurityEvent> deque = eventsBySource.get(sourceId);
        if (deque == null) {
            throw new LogSourceNotFoundException(sourceId);
        }
        SecurityEvent event = new SecurityEvent(eventIds.incrementAndGet(), sourceId, eventType, severity, rawMessage, occurredAt);
        synchronized (deque) {
            deque.addLast(event);
            if (deque.size() > MAX_EVENTS_PER_SOURCE) {
                deque.pollFirst();
            }
        }
        totalEvents.incrementAndGet();
        return event;
    }

    @Override
    public List<Incident> evaluateCorrelation(int sourceId) throws LogSourceNotFoundException, LogSourceOfflineException {
        LogSource source = requireSource(sourceId);
        if (source.isOffline()) {
            throw new LogSourceOfflineException(sourceId, source.getSourceName());
        }
        List<SecurityEvent> history;
        Deque<SecurityEvent> deque = eventsBySource.get(sourceId);
        synchronized (deque) {
            history = new ArrayList<>(deque);
        }
        List<CorrelationRule> active = rules.values().stream()
                .filter(CorrelationRule::isActive).filter(CorrelationRule::evaluatesEventStream).toList();
        if (history.isEmpty() || active.isEmpty() || !source.canRaiseIncidents()) {
            return List.of();
        }
        // sliding window anchored at the source's latest event, as wide as the widest active rule
        LocalDateTime latest = history.stream().map(SecurityEvent::getOccurredAt).max(Comparator.naturalOrder()).orElseThrow();
        int widest = active.stream().mapToInt(CorrelationRule::getWindowSeconds).max().orElse(0);
        LocalDateTime from = latest.minusSeconds(widest);
        List<SecurityEvent> window = history.stream().filter(e -> !e.getOccurredAt().isBefore(from)).toList();

        Severity severity = window.stream().map(SecurityEvent::getSeverity)
                .max(Comparator.naturalOrder()).orElse(Severity.LOW);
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
        if (!clients.containsKey(clientId)) {
            throw new IllegalArgumentException("Client with ID " + clientId + " does not exist");
        }
        if (!rules.containsKey(ruleId)) {
            throw new IllegalArgumentException("Rule with ID " + ruleId + " does not exist");
        }
        Incident incident = new Incident(incidentIds.incrementAndGet(), clientId, ruleId, severity,
                LocalDateTime.now(clock), IncidentStatus.OPEN, null);
        incidents.put(incident.getIncidentId(), incident);
        notifyListeners(incident.copy());
        return incident.copy();
    }

    @Override
    public synchronized Incident assignIncident(int incidentId, int analystId)
            throws IncidentNotFoundException, AnalystNotFoundException {
        Incident incident = requireIncident(incidentId);
        if (!analysts.containsKey(analystId)) {
            throw new AnalystNotFoundException(analystId);
        }
        incident.assignTo(analystId);
        return incident.copy();
    }

    @Override
    public synchronized Incident closeIncident(int incidentId, String resolutionNotes) throws IncidentNotFoundException {
        Incident incident = requireIncident(incidentId);
        incident.close(resolutionNotes);
        return incident.copy();
    }

    @Override
    public synchronized LogSource suppressLogSource(int sourceId, String reason) throws LogSourceNotFoundException {
        LogSource source = requireSource(sourceId);
        source.suppress(reason);
        return source.copy();
    }

    // ---- supporting operations --------------------------------------------

    @Override
    public void flushEvents() {
        // nothing is buffered in memory
    }

    @Override
    public synchronized Incident raiseSilentSourceIncident(int sourceId, int silenceRuleId) throws LogSourceNotFoundException {
        LogSource source = requireSource(sourceId);
        CorrelationRule rule = rules.get(silenceRuleId);
        if (rule == null) {
            throw new IllegalArgumentException("Rule with ID " + silenceRuleId + " does not exist");
        }
        source.markOffline("No events received for " + rule.getWindowSeconds() + " seconds (silent-source sweep)");
        return raiseIncident(source.getClientId(), silenceRuleId, Severity.LOW);
    }

    @Override
    public synchronized LogSource reactivateLogSource(int sourceId) throws LogSourceNotFoundException {
        LogSource source = requireSource(sourceId);
        source.activate();
        return source.copy();
    }

    @Override
    public void addIncidentListener(Consumer<Incident> listener) {
        listeners.add(listener);
    }

    @Override
    public LogSource getLogSource(int sourceId) throws LogSourceNotFoundException {
        return requireSource(sourceId).copy();
    }

    @Override
    public Incident getIncident(int incidentId) throws IncidentNotFoundException {
        return requireIncident(incidentId).copy();
    }

    @Override
    public List<Client> getAllClients() {
        return clients.values().stream().sorted(Comparator.comparingInt(Client::getClientId)).toList();
    }

    @Override
    public List<LogSource> getAllLogSources() {
        return sources.values().stream().map(LogSource::copy).sorted(Comparator.comparingInt(LogSource::getSourceId)).toList();
    }

    @Override
    public List<Analyst> getAllAnalysts() {
        return analysts.values().stream().sorted(Comparator.comparingInt(Analyst::getAnalystId)).toList();
    }

    @Override
    public List<CorrelationRule> getAllCorrelationRules() {
        return rules.values().stream().sorted(Comparator.comparingInt(CorrelationRule::getRuleId)).toList();
    }

    @Override
    public List<Incident> getOpenIncidents() {
        return incidents.values().stream().filter(Incident::isOpen).map(Incident::copy)
                .sorted(Comparator.comparing(Incident::getRaisedAt)).toList();
    }

    // ---- helpers -------------------------------------------------------------

    private LogSource requireSource(int sourceId) throws LogSourceNotFoundException {
        LogSource s = sources.get(sourceId);
        if (s == null) {
            throw new LogSourceNotFoundException(sourceId);
        }
        return s;
    }

    private Incident requireIncident(int incidentId) throws IncidentNotFoundException {
        Incident i = incidents.get(incidentId);
        if (i == null) {
            throw new IncidentNotFoundException(incidentId);
        }
        return i;
    }

    private void notifyListeners(Incident incident) {
        for (Consumer<Incident> l : listeners) {
            try {
                l.accept(incident);
            } catch (RuntimeException e) {
                System.err.println("[warn] incident listener failed: " + e.getMessage());
            }
        }
    }
}
