package tests;

import dao.InMemoryCyberSentinelService;
import entity.LogSource;
import entity.SourceStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import pipeline.LatencyStats;
import pipeline.PipelineConfig;
import pipeline.PipelineMetrics;
import pipeline.SentinelPipeline;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * TC10 - "Measuring What Matters". 200 simulated log sources on virtual threads emit a sustained
 * 5,000 events/second (25 each) with injected attack sequences, through the full pipeline
 * (bounded queues, worker pool, incremental correlation, incident persistence, on-call routing).
 * Acceptance criterion: every incident is raised within 10 seconds of the attack's final event.
 * The dao is the in-memory implementation, so no database is needed.
 */
@Tag("load")
class LatencyLoadTest {

    private static final int SOURCES = 200;
    private static final double TARGET_EVENTS_PER_SECOND = 5_000;
    private static final Duration RUN = Duration.ofSeconds(10);
    private static final double MAX_LATENCY_MS = 10_000;

    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    @DisplayName("TC10 - 5,000 events/s across 200 sources: attack -> incident latency stays under 10 s")
    void tc10_latencyUnderLoad() throws Exception {
        InMemoryCyberSentinelService service = InMemoryCyberSentinelService.withSampleData();   // 10 clients, 20 sources
        for (int i = service.getAllLogSources().size(); i < SOURCES; i++) {
            service.registerLogSource(new LogSource(0, (i % 10) + 1, "load-src-" + i, "Endpoint", SourceStatus.ACTIVE));
        }
        PipelineConfig config = PipelineConfig.defaults()
                .withRate(TARGET_EVENTS_PER_SECOND / SOURCES)       // 25 events/s per source
                .withAttackChance(0.0005);                          // ~2-3 attacks per second overall

        SentinelPipeline pipeline = new SentinelPipeline(service, config);
        pipeline.start();
        long startNanos = System.nanoTime();
        Thread.sleep(RUN.toMillis());
        pipeline.stopProducers();
        double seconds = (System.nanoTime() - startNanos) / 1e9;
        Thread.sleep(300);                                          // producers finish their last event
        while (pipeline.bus().backlog() > 0) {                      // workers drain the queues
            Thread.sleep(20);
        }
        Thread.sleep(100);

        PipelineMetrics m = pipeline.metrics();
        LatencyStats latency = m.latency().snapshot();
        double achieved = m.totalEvents() / seconds;
        pipeline.close();

        System.out.printf("[TC10] sources=%d producers=%d events=%,d in %.1fs -> %,.0f events/s%n",
                SOURCES, pipeline.producerCount(), m.totalEvents(), seconds, achieved);
        System.out.printf("[TC10] attacks completed=%d incidents raised=%d latency avg=%.2fms p99=%.2fms max=%.2fms%n",
                m.attacksCompleted(), m.incidentsRaised(), latency.avgMs(), latency.p99Ms(), latency.maxMs());

        assertTrue(pipeline.producerCount() == SOURCES, "one producer per simulated source");
        assertTrue(achieved >= TARGET_EVENTS_PER_SECOND * 0.9,
                "sustained load should be ~5,000 events/s but was " + Math.round(achieved));
        assertTrue(m.attacksCompleted() > 0, "attack sequences must have been injected");
        assertTrue(m.incidentsRaised() >= m.attacksCompleted(),
                "every completed attack must be detected: " + m.incidentsRaised() + " < " + m.attacksCompleted());
        assertTrue(latency.maxMs() < MAX_LATENCY_MS,
                "worst attack -> incident latency was " + latency.maxMs() + " ms (limit 10,000 ms)");
    }
}
