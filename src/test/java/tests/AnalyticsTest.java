package tests;

import dao.CyberSentinelAnalytics;
import entity.Client;
import entity.ClientIncidentCount;
import entity.Incident;
import entity.IncidentStatus;
import entity.LogSource;
import entity.Severity;
import entity.SourceStatus;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static tests.TestData.T0;

/** TC08 - in-memory analytics with normal data, empty input and ties. */
class AnalyticsTest {

    private final CyberSentinelAnalytics analytics = new CyberSentinelAnalytics();

    private static Incident incident(int id, int client, Severity sev, IncidentStatus status) {
        return new Incident(id, client, 1, sev, T0.plusMinutes(id), status, status == IncidentStatus.OPEN ? null : 1);
    }

    private static final List<Client> CLIENTS = List.of(new Client(1, "Alpha"), new Client(2, "Bravo"),
            new Client(3, "Charlie"), new Client(4, "Delta"));

    private static final List<LogSource> SOURCES = List.of(
            new LogSource(1, 1, "a-fw", "Firewall", SourceStatus.ACTIVE),
            new LogSource(2, 1, "a-srv", "Server", SourceStatus.OFFLINE),
            new LogSource(3, 2, "b-fw", "Firewall", SourceStatus.ACTIVE),
            new LogSource(4, 3, "c-ep", "Endpoint", SourceStatus.SUPPRESSED));

    @Test
    void getSourcesByStatus_filtersAndHandlesEmpty() {
        assertEquals(List.of(1, 3), analytics.getSourcesByStatus(SOURCES, SourceStatus.ACTIVE)
                .stream().map(LogSource::getSourceId).toList());
        assertEquals(1, analytics.getSourcesByStatus(SOURCES, SourceStatus.OFFLINE).size());
        assertTrue(analytics.getSourcesByStatus(List.of(), SourceStatus.ACTIVE).isEmpty());
        assertTrue(analytics.getSourcesByStatus(null, SourceStatus.ACTIVE).isEmpty());
    }

    @Test
    @DisplayName("TC08 - GetIncidentCountBySeverity: correct counts; empty input gives an empty map")
    void tc08_incidentCountBySeverity() {
        List<Incident> incidents = List.of(incident(1, 1, Severity.HIGH, IncidentStatus.OPEN),
                incident(2, 1, Severity.HIGH, IncidentStatus.CLOSED), incident(3, 2, Severity.CRITICAL, IncidentStatus.OPEN),
                incident(4, 3, Severity.LOW, IncidentStatus.ASSIGNED));

        Map<Severity, Long> counts = analytics.getIncidentCountBySeverity(incidents);

        assertEquals(Map.of(Severity.HIGH, 2L, Severity.CRITICAL, 1L, Severity.LOW, 1L), counts);
        assertEquals(List.of(Severity.LOW, Severity.HIGH, Severity.CRITICAL), List.copyOf(counts.keySet()),
                "ordered by severity");
        assertTrue(analytics.getIncidentCountBySeverity(List.of()).isEmpty());
    }

    @Test
    @DisplayName("TC08 - GetSilentSources: stale and never-seen sources; suppressed ignored; empty input")
    void tc08_silentSources() {
        LocalDateTime now = T0.plusHours(1);
        Map<Integer, LocalDateTime> lastSeen = Map.of(
                1, now.minusMinutes(1),          // fresh
                2, now.minusMinutes(10),         // stale
                4, now.minusMinutes(30));        // stale but suppressed
        // source 3 has never sent anything -> silent

        List<Integer> silent = analytics.getSilentSources(SOURCES, lastSeen, Duration.ofMinutes(5), now)
                .stream().map(LogSource::getSourceId).toList();

        assertEquals(List.of(2, 3), silent);
        assertTrue(analytics.getSilentSources(List.of(), lastSeen, Duration.ofMinutes(5), now).isEmpty());
    }

    @Test
    @DisplayName("TC08 - GetMostAffectedClients: ranking by open incidents, ties by client ID, closed ignored")
    void tc08_mostAffectedClients_rankingAndTies() {
        List<Incident> incidents = List.of(
                incident(1, 2, Severity.HIGH, IncidentStatus.OPEN), incident(2, 2, Severity.LOW, IncidentStatus.ASSIGNED),
                incident(3, 3, Severity.HIGH, IncidentStatus.OPEN), incident(4, 3, Severity.HIGH, IncidentStatus.OPEN),
                incident(5, 1, Severity.HIGH, IncidentStatus.OPEN),
                incident(6, 1, Severity.HIGH, IncidentStatus.CLOSED), incident(7, 1, Severity.HIGH, IncidentStatus.CLOSED),
                incident(8, 4, Severity.HIGH, IncidentStatus.CLOSED));

        List<ClientIncidentCount> top = analytics.getMostAffectedClients(CLIENTS, incidents, 3);

        assertEquals(List.of(new ClientIncidentCount(2, "Bravo", 2), new ClientIncidentCount(3, "Charlie", 2),
                new ClientIncidentCount(1, "Alpha", 1)), top);
        assertEquals(2, analytics.getMostAffectedClients(CLIENTS, incidents, 2).size());
        assertThrows(UnsupportedOperationException.class, () -> top.add(new ClientIncidentCount(9, "X", 1)),
                "result is immutable");
    }

    @Test
    void tc08_mostAffectedClients_emptyOrZeroTopN() {
        assertTrue(analytics.getMostAffectedClients(CLIENTS, List.of(), 5).isEmpty());
        assertTrue(analytics.getMostAffectedClients(List.of(), List.of(incident(1, 1, Severity.LOW, IncidentStatus.OPEN)), 5).isEmpty());
        assertTrue(analytics.getMostAffectedClients(CLIENTS, List.of(incident(1, 1, Severity.LOW, IncidentStatus.OPEN)), 0).isEmpty());
    }
}
