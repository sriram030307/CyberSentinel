package tests;

import dao.ICyberSentinelService;
import entity.Incident;
import entity.IncidentStatus;
import entity.LogSource;
import entity.SequenceRule;
import entity.Severity;
import entity.SourceStatus;
import entity.ThresholdRule;
import exception.LogSourceNotFoundException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import pipeline.CorrelationEngine;
import pipeline.EventBus;
import pipeline.PipelineMetrics;
import pipeline.SourceRegistry;

import java.time.Clock;
import java.time.LocalDateTime;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static tests.TestData.envelope;
import static tests.TestData.event;

/** TC09 - raising incidents through the pipeline with the dao interface mocked (no database). */
class ServiceMockTest {

    private ICyberSentinelService dao;
    private CorrelationEngine engine;
    private PipelineMetrics metrics;

    @BeforeEach
    void setUp() {
        dao = mock(ICyberSentinelService.class);
        when(dao.raiseIncident(anyInt(), anyInt(), any(Severity.class))).thenAnswer(inv ->
                new Incident(101, inv.getArgument(0), inv.getArgument(1), inv.getArgument(2),
                        LocalDateTime.now(), IncidentStatus.OPEN, null));

        SourceRegistry registry = new SourceRegistry(Clock.systemDefaultZone());
        registry.register(new LogSource(1, 1, "northwind-fw-01", "Firewall", SourceStatus.ACTIVE));
        metrics = new PipelineMetrics();
        engine = new CorrelationEngine(dao, registry, metrics, new EventBus(1, 10));
        engine.updateRules(List.of(new ThresholdRule(1, "Brute Force Login", 60, true, "LOGIN_FAILED", 5),
                new SequenceRule(2, "Credential Compromise Chain", 120, true,
                        List.of("LOGIN_FAILED", "LOGIN_SUCCESS", "PRIV_ESCALATION"))));
    }

    @Test
    @DisplayName("TC09 - a detected attack is persisted exactly once through the mocked dao interface")
    void tc09_raiseIncident_persistedOnce_withMockedDao() throws Exception {
        engine.process(envelope(event("LOGIN_FAILED", 0)));
        engine.process(envelope(event("LOGIN_SUCCESS", 5)));
        List<Incident> raised = engine.process(envelope(event(1, "PRIV_ESCALATION", Severity.CRITICAL, 10)));

        assertEquals(1, raised.size());
        verify(dao, times(1)).raiseIncident(1, 2, Severity.CRITICAL);
        verify(dao, times(1)).raiseIncident(anyInt(), anyInt(), any(Severity.class));
        verify(dao, times(3)).ingestEvent(eq(1), anyString(), any(Severity.class), anyString(), any(LocalDateTime.class));
    }

    @Test
    void benignTraffic_neverCallsRaiseIncident() throws Exception {
        for (int i = 0; i < 50; i++) {
            engine.process(envelope(event("HEARTBEAT", i)));
        }
        verify(dao, times(50)).ingestEvent(eq(1), anyString(), any(Severity.class), anyString(), any(LocalDateTime.class));
        verify(dao, never()).raiseIncident(anyInt(), anyInt(), any(Severity.class));
    }

    @Test
    void eventRejectedByTheDao_isCountedAndNotCorrelated() throws Exception {
        when(dao.ingestEvent(eq(1), anyString(), any(Severity.class), anyString(), any(LocalDateTime.class)))
                .thenThrow(new LogSourceNotFoundException(1));

        List<Incident> raised = engine.process(envelope(event("LOGIN_FAILED", 0)));

        assertTrue(raised.isEmpty());
        assertEquals(1, metrics.rejectedEvents());
        verify(dao, never()).raiseIncident(anyInt(), anyInt(), any(Severity.class));
    }
}
