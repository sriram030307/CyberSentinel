package tests;

import dao.ICyberSentinelService;
import entity.Analyst;
import entity.Incident;
import entity.IncidentStatus;
import entity.Severity;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import pipeline.PageResult;
import pipeline.PagingChannel;
import pipeline.PagingOutcome;
import pipeline.OnCallPager;

import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** On-call paging fan-out over several channels with escalation to the secondary. */
class OnCallPagerTest {

    /** Channel that takes a fixed time and acknowledges only for the given analysts. */
    private record FakeChannel(String name, long millis, Set<Integer> acksFrom, Set<String> threads)
            implements PagingChannel {
        @Override
        public PageResult send(Analyst analyst, Incident incident) {
            threads.add(Thread.currentThread().toString());
            try {
                Thread.sleep(millis);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return new PageResult(name, analyst.getAnalystId(), acksFrom.contains(analyst.getAnalystId()));
        }
    }

    private ICyberSentinelService dao;
    private ExecutorService executor;
    private final Set<String> threads = ConcurrentHashMap.newKeySet();

    @BeforeEach
    void setUp() {
        dao = mock(ICyberSentinelService.class);
        when(dao.getAllAnalysts()).thenReturn(List.of(new Analyst(1, "Arjun", "Mehta", "arjun@aegis.com"),
                new Analyst(2, "Priya", "Raman", "priya@aegis.com")));
        executor = Executors.newVirtualThreadPerTaskExecutor();
    }

    @AfterEach
    void tearDown() {
        executor.shutdownNow();
    }

    private static Incident critical() {
        return new Incident(7, 1, 2, Severity.CRITICAL, TestData.T0, IncidentStatus.OPEN, null);
    }

    private OnCallPager pager(Set<Integer> ackFrom) {
        List<PagingChannel> channels = List.of(new FakeChannel("SMS", 300, ackFrom, threads),
                new FakeChannel("Email", 300, Set.of(), threads), new FakeChannel("Slack", 300, ackFrom, threads));
        return new OnCallPager(dao, channels, executor, Duration.ofSeconds(2), 1, 2);
    }

    @Test
    void criticalIncident_pagesAllChannelsConcurrently_andAssignsTheAcknowledger() throws Exception {
        long start = System.nanoTime();
        PagingOutcome outcome = pager(Set.of(1)).page(critical());
        long elapsedMs = (System.nanoTime() - start) / 1_000_000;

        assertEquals(1, outcome.acknowledgedBy());
        assertFalse(outcome.escalated());
        assertEquals(3, threads.size(), "each channel ran on its own thread");
        assertTrue(elapsedMs < 800, "3 x 300 ms channels in parallel, took " + elapsedMs + " ms");
        verify(dao).assignIncident(7, 1);
    }

    @Test
    void noAckFromPrimary_escalatesToSecondary() throws Exception {
        PagingOutcome outcome = pager(Set.of(2)).page(critical());

        assertEquals(2, outcome.acknowledgedBy());
        assertTrue(outcome.escalated());
        verify(dao, never()).assignIncident(7, 1);
        verify(dao).assignIncident(7, 2);
    }

    @Test
    void nobodyAcknowledges_incidentStaysUnassigned() throws Exception {
        PagingOutcome outcome = pager(Set.of()).page(critical());
        assertNull(outcome.acknowledgedBy());
        verify(dao, never()).assignIncident(anyInt(), anyInt());
    }

    @Test
    void nonCriticalIncident_isNotPaged() throws Exception {
        Incident high = new Incident(8, 1, 2, Severity.HIGH, TestData.T0, IncidentStatus.OPEN, null);
        PagingOutcome outcome = pager(Set.of(1)).page(high);
        assertNull(outcome.acknowledgedBy());
        assertTrue(threads.isEmpty());
        verify(dao, never()).assignIncident(anyInt(), anyInt());
    }
}
