package tests;

import dao.CyberSentinelAnalytics;
import dao.InMemoryCyberSentinelService;
import entity.Incident;
import entity.Severity;
import entity.SourceStatus;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import pipeline.SilentSourceSweep;
import pipeline.SourceRegistry;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Scheduled silent-source sweep, driven by a test clock instead of real waiting. */
class SilentSourceSweepTest {

    private MutableClock clock;
    private InMemoryCyberSentinelService service;
    private SourceRegistry registry;
    private SilentSourceSweep sweep;

    @BeforeEach
    void setUp() {
        clock = new MutableClock(Instant.parse("2026-11-18T10:00:00Z"));
        service = TestData.service();
        registry = new SourceRegistry(clock);
        registry.registerAll(service.getAllLogSources());
        registry.startSilenceTimers();
        sweep = new SilentSourceSweep(service, registry, new CyberSentinelAnalytics(), Duration.ofMinutes(5), clock,
                TestData.SILENCE_RULE);
    }

    @Test
    @DisplayName("TC04 - a source silent for 5 minutes is marked Offline and gets its own alert")
    void tc04_sourceSilentForFiveMinutes_isMarkedOfflineAndAlerted() throws Exception {
        clock.advance(Duration.ofMinutes(4));
        registry.touch(2);                          // source 2 keeps talking, source 1 stays silent
        clock.advance(Duration.ofMinutes(1).plusSeconds(1));

        List<Incident> raised = sweep.sweepOnce();

        assertEquals(1, raised.size());
        Incident alert = raised.get(0);
        assertEquals(TestData.SILENCE_RULE, alert.getRuleId());
        assertEquals(Severity.LOW, alert.getSeverity(), "silence is a lower-severity condition");
        assertEquals(SourceStatus.OFFLINE, service.getLogSource(1).getStatus());
        assertEquals(SourceStatus.OFFLINE, registry.get(1).getStatus());
        assertEquals(SourceStatus.ACTIVE, service.getLogSource(2).getStatus());
    }

    @Test
    void sourceSilentForLessThanFiveMinutes_isNotFlagged() {
        clock.advance(Duration.ofMinutes(4).plusSeconds(59));
        assertTrue(sweep.sweepOnce().isEmpty());
    }

    @Test
    void offlineSource_isNotAlertedTwice() {
        clock.advance(Duration.ofMinutes(6));
        assertEquals(2, sweep.sweepOnce().size());
        clock.advance(Duration.ofMinutes(6));
        assertTrue(sweep.sweepOnce().isEmpty(), "already offline - no duplicate incident");
    }

    @Test
    void suppressedSource_isNeverReportedSilent() throws Exception {
        service.suppressLogSource(1, "maintenance window");
        registry.register(service.getLogSource(1));
        clock.advance(Duration.ofMinutes(10));
        List<Incident> raised = sweep.sweepOnce();
        assertEquals(1, raised.size(), "only source 2");
        assertEquals(SourceStatus.SUPPRESSED, service.getLogSource(1).getStatus());
    }
}
