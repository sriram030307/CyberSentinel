package pipeline;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.LongAdder;

/** Counters updated on the hot path (LongAdder = low contention) and read by the dashboard. */
public class PipelineMetrics {

    private final LongAdder totalEvents = new LongAdder();
    private final LongAdder rejectedEvents = new LongAdder();
    private final LongAdder incidentsRaised = new LongAdder();
    private final LongAdder attacksInjected = new LongAdder();
    private final LongAdder attacksCompleted = new LongAdder();
    private final Map<Integer, LongAdder> eventsPerClient = new ConcurrentHashMap<>();
    private final LatencyRecorder latency = new LatencyRecorder();

    private long lastTotal;
    private long lastNanos = System.nanoTime();

    public void recordEvent(int clientId) {
        totalEvents.increment();
        eventsPerClient.computeIfAbsent(clientId, k -> new LongAdder()).increment();
    }

    public void recordRejected() {
        rejectedEvents.increment();
    }

    public void recordIncident() {
        incidentsRaised.increment();
    }

    public void recordAttackInjected() {
        attacksInjected.increment();
    }

    /** Called when the final event of an injected attack has been published. */
    public void recordAttackCompleted() {
        attacksCompleted.increment();
    }

    public long attacksCompleted() {
        return attacksCompleted.sum();
    }

    public long totalEvents() {
        return totalEvents.sum();
    }

    public long rejectedEvents() {
        return rejectedEvents.sum();
    }

    public long incidentsRaised() {
        return incidentsRaised.sum();
    }

    public long attacksInjected() {
        return attacksInjected.sum();
    }

    public long eventsForClient(int clientId) {
        LongAdder a = eventsPerClient.get(clientId);
        return a == null ? 0 : a.sum();
    }

    public LatencyRecorder latency() {
        return latency;
    }

    /** Events ingested per second since the previous call (the running throughput counter). */
    public synchronized double throughputSinceLastCall() {
        long now = System.nanoTime();
        long total = totalEvents.sum();
        double seconds = (now - lastNanos) / 1_000_000_000.0;
        double rate = seconds <= 0 ? 0 : (total - lastTotal) / seconds;
        lastTotal = total;
        lastNanos = now;
        return rate;
    }
}
