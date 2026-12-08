package pipeline;

import entity.Client;

import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;

/**
 * Concurrent client threat aggregation for the SOC dashboard: each client's open-incident count and
 * event-volume rate is computed in its own CompletableFuture, then joined with allOf.
 */
public class ThreatAggregator {

    private record Sample(long total, long nanos) {
    }

    private final PipelineMetrics metrics;
    private final IncidentTracker tracker;
    private final Executor executor;
    private final Map<Integer, Sample> previous = new ConcurrentHashMap<>();

    public ThreatAggregator(PipelineMetrics metrics, IncidentTracker tracker, Executor executor) {
        this.metrics = metrics;
        this.tracker = tracker;
        this.executor = executor;
    }

    /** Most-threatened clients first (open incidents, then event rate). */
    public List<ClientThreatSummary> aggregate(List<Client> clients) {
        long now = System.nanoTime();
        List<CompletableFuture<ClientThreatSummary>> futures = clients.stream()
                .map(c -> CompletableFuture.supplyAsync(() -> summarise(c, now), executor))
                .toList();
        CompletableFuture.allOf(futures.toArray(CompletableFuture[]::new)).join();
        return futures.stream().map(CompletableFuture::join)
                .sorted(Comparator.comparingLong(ClientThreatSummary::openIncidents).reversed()
                        .thenComparing(Comparator.comparingDouble(ClientThreatSummary::eventsPerSecond).reversed())
                        .thenComparingInt(ClientThreatSummary::clientId))
                .toList();
    }

    private ClientThreatSummary summarise(Client client, long now) {
        long total = metrics.eventsForClient(client.getClientId());
        Sample prev = previous.put(client.getClientId(), new Sample(total, now));
        double rate = 0;
        if (prev != null && now > prev.nanos()) {
            rate = (total - prev.total()) / ((now - prev.nanos()) / 1_000_000_000.0);
        }
        long open = tracker.openCountForClient(client.getClientId());
        return new ClientThreatSummary(client.getClientId(), client.getCompanyName(), open, rate, total);
    }
}
