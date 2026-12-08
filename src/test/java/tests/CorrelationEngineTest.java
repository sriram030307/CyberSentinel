package tests;

import dao.InMemoryCyberSentinelService;
import entity.Incident;
import entity.Severity;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import pipeline.CorrelationEngine;
import pipeline.EventBus;
import pipeline.PipelineMetrics;
import pipeline.SourceRegistry;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static tests.TestData.envelope;
import static tests.TestData.event;

/** The streaming path: events go through the engine's incremental per-source state. */
class CorrelationEngineTest {

    private InMemoryCyberSentinelService service;
    private CorrelationEngine engine;
    private PipelineMetrics metrics;

    @BeforeEach
    void setUp() {
        service = TestData.service();
        SourceRegistry registry = new SourceRegistry(Clock.systemDefaultZone());
        registry.registerAll(service.getAllLogSources());
        metrics = new PipelineMetrics();
        engine = new CorrelationEngine(service, registry, metrics, new EventBus(1, 100));
        engine.updateRules(service.getAllCorrelationRules());
    }

    private List<Incident> feed(String... typesOneSecondApart) {
        List<Incident> raised = new ArrayList<>();
        for (int i = 0; i < typesOneSecondApart.length; i++) {
            raised.addAll(engine.process(envelope(event(typesOneSecondApart[i], i))));
        }
        return raised;
    }

    @Test
    @DisplayName("TC01 - a single benign event raises no incident")
    void tc01_singleBenignEvent_raisesNoIncident() {
        List<Incident> raised = engine.process(envelope(event("HEARTBEAT", 0)));
        assertTrue(raised.isEmpty());
        assertTrue(service.getOpenIncidents().isEmpty());
        assertEquals(1, service.getStoredEventCount(), "the event is still persisted");
    }

    @Test
    @DisplayName("TC02 - a multi-stage attack inside the rule window raises an incident")
    void tc02_attackSequenceInsideWindow_raisesIncident() {
        List<Incident> raised = feed("LOGIN_FAILED", "DNS_QUERY", "LOGIN_SUCCESS", "PRIV_ESCALATION");
        assertEquals(1, raised.size());
        assertEquals(TestData.CHAIN_RULE, raised.get(0).getRuleId());
        assertEquals(TestData.CLIENT, raised.get(0).getClientId());
        assertEquals(1, service.getOpenIncidents().size());
    }

    @Test
    @DisplayName("TC03 - the same sequence spread beyond the window raises no incident")
    void tc03_sameSequenceBeyondWindow_raisesNoIncident() {
        List<Incident> raised = new ArrayList<>();
        raised.addAll(engine.process(envelope(event("LOGIN_FAILED", 0))));
        raised.addAll(engine.process(envelope(event("LOGIN_SUCCESS", 60))));
        raised.addAll(engine.process(envelope(event("PRIV_ESCALATION", 121))));   // window is 120 s
        assertTrue(raised.isEmpty());
        assertTrue(service.getOpenIncidents().isEmpty());
    }

    @Test
    void thresholdBurst_raisesExactlyOneIncidentPerBurst() {
        List<Incident> raised = feed("LOGIN_FAILED", "LOGIN_FAILED", "LOGIN_FAILED", "LOGIN_FAILED", "LOGIN_FAILED",
                "LOGIN_FAILED");
        assertEquals(1, raised.size());
        assertEquals(TestData.BRUTE_FORCE_RULE, raised.get(0).getRuleId());
    }

    @Test
    void incidentSeverity_isTheSeverityOfTheCompletingEvent() {
        engine.process(envelope(event("LOGIN_FAILED", 0)));
        engine.process(envelope(event("LOGIN_SUCCESS", 1)));
        List<Incident> raised = engine.process(envelope(event(TestData.SOURCE, "PRIV_ESCALATION", Severity.CRITICAL, 2)));
        assertEquals(Severity.CRITICAL, raised.get(0).getSeverity());
    }

    @Test
    void suppressedSource_eventsArePersistedButRaiseNoIncident() throws Exception {
        SourceRegistry registry = new SourceRegistry(Clock.systemDefaultZone());
        service.suppressLogSource(TestData.SOURCE, "known noisy scanner");
        registry.registerAll(service.getAllLogSources());
        engine = new CorrelationEngine(service, registry, metrics, new EventBus(1, 100));
        engine.updateRules(service.getAllCorrelationRules());

        List<Incident> raised = feed("LOGIN_FAILED", "LOGIN_SUCCESS", "PRIV_ESCALATION");

        assertTrue(raised.isEmpty());
        assertEquals(3, service.getStoredEventCount());
    }

    @Test
    void eventsFromDifferentSources_doNotCombine() {
        List<Incident> raised = new ArrayList<>();
        raised.addAll(engine.process(envelope(event(1, "LOGIN_FAILED", Severity.MEDIUM, 0))));
        raised.addAll(engine.process(envelope(event(2, "LOGIN_SUCCESS", Severity.MEDIUM, 1))));
        raised.addAll(engine.process(envelope(event(1, "PRIV_ESCALATION", Severity.HIGH, 2))));
        assertTrue(raised.isEmpty(), "state is kept per source");
    }

    @Test
    void latencyIsRecordedForEveryDetectedAttack() {
        feed("LOGIN_FAILED", "LOGIN_SUCCESS", "PRIV_ESCALATION");
        assertEquals(1, metrics.latency().snapshot().count());
        assertEquals(1, metrics.incidentsRaised());
    }
}
