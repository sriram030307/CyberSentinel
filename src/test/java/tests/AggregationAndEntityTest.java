package tests;

import entity.Analyst;
import entity.Client;
import entity.Incident;
import entity.IncidentStatus;
import entity.LogSource;
import entity.SecurityEvent;
import entity.Severity;
import entity.SourceStatus;
import entity.ThresholdRule;
import org.junit.jupiter.api.Test;
import pipeline.ClientThreatSummary;
import pipeline.IncidentTracker;
import pipeline.PipelineMetrics;
import pipeline.ThreatAggregator;

import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static tests.TestData.T0;

/** Concurrent client aggregation, plus the validation rules kept inside the entity classes. */
class AggregationAndEntityTest {

    @Test
    void concurrentAggregation_givesPerClientOpenIncidentsAndVolume() throws Exception {
        PipelineMetrics metrics = new PipelineMetrics();
        IncidentTracker tracker = new IncidentTracker();
        tracker.upsert(new Incident(1, 2, 1, Severity.HIGH, T0, IncidentStatus.OPEN, null));
        tracker.upsert(new Incident(2, 2, 1, Severity.LOW, T0, IncidentStatus.ASSIGNED, 1));
        tracker.upsert(new Incident(3, 1, 1, Severity.LOW, T0, IncidentStatus.CLOSED, 1));
        for (int i = 0; i < 30; i++) {
            metrics.recordEvent(1);
        }
        for (int i = 0; i < 10; i++) {
            metrics.recordEvent(2);
        }
        try (ExecutorService pool = Executors.newVirtualThreadPerTaskExecutor()) {
            ThreatAggregator aggregator = new ThreatAggregator(metrics, tracker, pool);
            List<Client> clients = List.of(new Client(1, "Alpha"), new Client(2, "Bravo"), new Client(3, "Charlie"));

            List<ClientThreatSummary> first = aggregator.aggregate(clients);
            assertEquals(List.of(2, 1, 3), first.stream().map(ClientThreatSummary::clientId).toList(),
                    "most open incidents first, then volume");
            assertEquals(2, first.get(0).openIncidents());
            assertEquals(30, first.get(1).totalEvents());

            Thread.sleep(50);
            for (int i = 0; i < 20; i++) {
                metrics.recordEvent(3);
            }
            List<ClientThreatSummary> second = aggregator.aggregate(clients);
            ClientThreatSummary charlie = second.stream().filter(s -> s.clientId() == 3).findFirst().orElseThrow();
            assertTrue(charlie.eventsPerSecond() > 0, "rate is computed from the change since the last refresh");
        }
    }

    @Test
    void entityRules_areEnforcedInSettersAndConstructors() {
        assertThrows(IllegalArgumentException.class, () -> new Analyst(1, "A", "B", "not-an-email"));
        assertThrows(IllegalArgumentException.class, () -> new Client(1, "   "));
        assertThrows(IllegalArgumentException.class, () -> new ThresholdRule(1, "R", 0, true, "X", 3));
        assertThrows(IllegalArgumentException.class,
                () -> new SecurityEvent(1, 1, "HEARTBEAT", Severity.LOW, "x".repeat(501), T0));
        assertThrows(IllegalStateException.class, () -> {
            Incident i = new Incident(1, 1, 1, Severity.LOW, T0, IncidentStatus.CLOSED, 1);
            i.assignTo(2);
        });
    }

    @Test
    void entityDefaults_andNormalisation() {
        assertEquals(SourceStatus.ACTIVE, new LogSource().getStatus());
        assertEquals(IncidentStatus.OPEN, new Incident().getStatus());
        assertEquals("LOGIN_FAILED", new SecurityEvent(1, 1, " login_failed ", Severity.LOW, null, T0).getEventType());
        assertEquals("arjun.mehta@aegiscyber.com", new Analyst(1, "Arjun", "Mehta", "Arjun.Mehta@AegisCyber.com").getEmail());
        assertEquals(Severity.CRITICAL, Severity.fromLabel("critical"));
    }
}
