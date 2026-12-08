package pipeline;

import java.time.Duration;
import java.util.List;
import java.util.Properties;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Tunables for the simulated real-time pipeline. Loaded from app.properties by the console, built
 * directly in the tests.
 *
 * @param eventsPerSourcePerSecond mean emission rate of each simulated log source
 * @param attackChancePerEvent     probability that a producer starts an injected attack instead of a benign event
 * @param workerCount              correlation worker threads (= queue partitions)
 * @param queueCapacity            bounded capacity of each partition queue
 * @param sweepPeriod              how often the silent-source sweep runs (spec: 30 s)
 * @param staleAfter               silence that marks a source offline (spec: 5 min)
 * @param flushPeriod              how often buffered events are batch-written
 * @param pagerAckTimeout          how long an analyst has to acknowledge before escalation
 * @param pagerAckProbability      chance that a simulated channel gets an acknowledgement
 * @param primaryAnalystId         on-call primary
 * @param secondaryAnalystId       on-call secondary (escalation target)
 * @param silentSourceIds          sources whose producer is never started, to demonstrate silent-source detection
 */
public record PipelineConfig(double eventsPerSourcePerSecond,
                             double attackChancePerEvent,
                             int workerCount,
                             int queueCapacity,
                             Duration sweepPeriod,
                             Duration staleAfter,
                             Duration flushPeriod,
                             Duration pagerAckTimeout,
                             double pagerAckProbability,
                             int primaryAnalystId,
                             int secondaryAnalystId,
                             Set<Integer> silentSourceIds) {

    public PipelineConfig {
        if (eventsPerSourcePerSecond <= 0) {
            throw new IllegalArgumentException("eventsPerSourcePerSecond must be > 0");
        }
        if (workerCount < 1 || queueCapacity < 1) {
            throw new IllegalArgumentException("workerCount and queueCapacity must be >= 1");
        }
        silentSourceIds = Set.copyOf(silentSourceIds);
    }

    public static PipelineConfig defaults() {
        return new PipelineConfig(5.0, 0.0005, defaultWorkers(), 10_000,
                Duration.ofSeconds(30), Duration.ofMinutes(5), Duration.ofSeconds(1),
                Duration.ofSeconds(3), 0.6, 1, 2, Set.of());
    }

    public static PipelineConfig fromProperties(Properties p) {
        PipelineConfig d = defaults();
        return new PipelineConfig(
                dbl(p, "pipeline.events.per.source.per.second", d.eventsPerSourcePerSecond()),
                dbl(p, "pipeline.attack.chance.per.event", d.attackChancePerEvent()),
                integer(p, "pipeline.workers", d.workerCount()),
                integer(p, "pipeline.queue.capacity", d.queueCapacity()),
                Duration.ofSeconds(integer(p, "sweep.period.seconds", 30)),
                Duration.ofSeconds(integer(p, "sweep.stale.after.seconds", 300)),
                Duration.ofMillis(integer(p, "events.flush.period.millis", 1000)),
                Duration.ofMillis(integer(p, "pager.ack.timeout.millis", 3000)),
                dbl(p, "pager.ack.probability", d.pagerAckProbability()),
                integer(p, "oncall.primary.analyst.id", 1),
                integer(p, "oncall.secondary.analyst.id", 2),
                ids(p.getProperty("simulation.silent.source.ids", "")));
    }

    public PipelineConfig withRate(double perSourcePerSecond) {
        return new PipelineConfig(perSourcePerSecond, attackChancePerEvent, workerCount, queueCapacity, sweepPeriod,
                staleAfter, flushPeriod, pagerAckTimeout, pagerAckProbability, primaryAnalystId, secondaryAnalystId,
                silentSourceIds);
    }

    public PipelineConfig withAttackChance(double chance) {
        return new PipelineConfig(eventsPerSourcePerSecond, chance, workerCount, queueCapacity, sweepPeriod,
                staleAfter, flushPeriod, pagerAckTimeout, pagerAckProbability, primaryAnalystId, secondaryAnalystId,
                silentSourceIds);
    }

    private static int defaultWorkers() {
        return Math.max(2, Math.min(8, Runtime.getRuntime().availableProcessors()));
    }

    private static double dbl(Properties p, String key, double fallback) {
        String v = p.getProperty(key);
        return v == null || v.isBlank() ? fallback : Double.parseDouble(v.trim());
    }

    private static int integer(Properties p, String key, int fallback) {
        String v = p.getProperty(key);
        return v == null || v.isBlank() ? fallback : Integer.parseInt(v.trim());
    }

    private static Set<Integer> ids(String csv) {
        if (csv == null || csv.isBlank()) {
            return Set.of();
        }
        return List.of(csv.split(",")).stream().map(String::trim).filter(s -> !s.isEmpty())
                .map(Integer::parseInt).collect(Collectors.toSet());
    }
}
