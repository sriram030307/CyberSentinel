package pipeline;

import dao.ICyberSentinelService;
import entity.CorrelationRule;
import entity.Incident;
import entity.LogSource;
import entity.SecurityEvent;
import entity.SourceStatus;
import exception.LogSourceNotFoundException;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The worker pool. One worker per {@link EventBus} partition takes events off its bounded queue,
 * persists them through the service, and feeds them to the per-source incremental rule state.
 *
 * <p>Correlation state is kept per source and updated incrementally ({@link CorrelationRule.State}), so each
 * event costs O(rules x steps) regardless of how much history the source has.</p>
 */
public class CorrelationEngine {

    /** One rule plus its incremental state for one source. */
    private record Slot(CorrelationRule rule, CorrelationRule.State state) {
    }

    /** All rule states for one source; rebuilt when the rule set changes. */
    private static final class SourceState {
        final long rulesVersion;
        final List<Slot> slots;

        SourceState(long rulesVersion, List<Slot> slots) {
            this.rulesVersion = rulesVersion;
            this.slots = slots;
        }
    }

    private final ICyberSentinelService service;
    private final SourceRegistry registry;
    private final PipelineMetrics metrics;
    private final EventBus bus;
    private final Map<Integer, SourceState> stateBySource = new ConcurrentHashMap<>();

    private volatile List<CorrelationRule> rules = List.of();
    private volatile long rulesVersion;
    private volatile boolean running;
    private ExecutorService workers;

    public CorrelationEngine(ICyberSentinelService service, SourceRegistry registry, PipelineMetrics metrics, EventBus bus) {
        this.service = service;
        this.registry = registry;
        this.metrics = metrics;
        this.bus = bus;
    }

    /** Replaces the rule set; only active, stream-driven rules are kept. Per-source states rebuild lazily. */
    public synchronized void updateRules(List<CorrelationRule> allRules) {
        this.rules = allRules.stream().filter(CorrelationRule::isActive).filter(CorrelationRule::evaluatesEventStream).toList();
        this.rulesVersion++;
    }

    public List<CorrelationRule> activeRules() {
        return rules;
    }

    public void start() {
        running = true;
        AtomicInteger n = new AtomicInteger();
        workers = Executors.newFixedThreadPool(bus.partitionCount(),
                r -> new Thread(r, "correlation-worker-" + n.incrementAndGet()));
        for (int i = 0; i < bus.partitionCount(); i++) {
            BlockingQueue<EventEnvelope> queue = bus.partition(i);
            workers.submit(() -> workerLoop(queue));
        }
    }

    /** Stops accepting work, drains what is already queued, then shuts the pool down. */
    public void stop() throws InterruptedException {
        running = false;
        if (workers != null) {
            workers.shutdown();
            if (!workers.awaitTermination(15, TimeUnit.SECONDS)) {
                workers.shutdownNow();
            }
        }
    }

    private void workerLoop(BlockingQueue<EventEnvelope> queue) {
        while (running || !queue.isEmpty()) {
            try {
                EventEnvelope envelope = queue.poll(100, TimeUnit.MILLISECONDS);
                if (envelope != null) {
                    process(envelope);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } catch (RuntimeException e) {
                // one bad event (e.g. a transient database error) must never kill a worker
                System.err.println("[worker] failed to process event: " + e.getMessage());
            }
        }
    }

    /**
     * Handles one event: persist, update metrics, correlate. Public so tests can drive it synchronously.
     * Must be called by one thread per source (the partitioning guarantees that in the pipeline).
     *
     * @return incidents raised by this event (usually empty)
     */
    public List<Incident> process(EventEnvelope envelope) {
        SecurityEvent e = envelope.event();
        int sourceId = e.getSourceId();
        try {
            service.ingestEvent(sourceId, e.getEventType(), e.getSeverity(), e.getRawMessage(), e.getOccurredAt());
        } catch (LogSourceNotFoundException ex) {
            metrics.recordRejected();
            return List.of();
        }
        metrics.recordEvent(envelope.clientId());
        registry.touch(sourceId);

        LogSource source = currentSource(sourceId);
        if (source == null || source.getStatus() == SourceStatus.SUPPRESSED) {
            return List.of();               // persisted, but a suppressed source cannot raise incidents
        }

        SourceState state = stateBySource.get(sourceId);
        if (state == null || state.rulesVersion != rulesVersion) {
            state = newState();
            stateBySource.put(sourceId, state);
        }
        List<Incident> raised = List.of();
        for (Slot slot : state.slots) {
            if (slot.state().onEvent(e)) {
                Incident incident = service.raiseIncident(source.getClientId(), slot.rule().getRuleId(), e.getSeverity());
                metrics.latency().record(System.nanoTime() - envelope.emittedNanos());
                metrics.recordIncident();
                if (raised.isEmpty()) {
                    raised = new ArrayList<>();
                }
                raised.add(incident);
            }
        }
        return raised;
    }

    /** Looks the source up in the registry; an Offline source that speaks again is reactivated. */
    private LogSource currentSource(int sourceId) {
        LogSource source = registry.get(sourceId);
        try {
            if (source == null) {
                source = service.getLogSource(sourceId);      // registered after start-up
                registry.register(source);
            }
            if (source.isOffline()) {
                source = service.reactivateLogSource(sourceId);
                registry.register(source);
            }
        } catch (LogSourceNotFoundException ex) {
            return null;
        }
        return source;
    }

    private SourceState newState() {
        long version = rulesVersion;
        List<Slot> slots = new ArrayList<>();
        for (CorrelationRule r : rules) {
            slots.add(new Slot(r, r.newState()));
        }
        return new SourceState(version, slots);
    }
}
