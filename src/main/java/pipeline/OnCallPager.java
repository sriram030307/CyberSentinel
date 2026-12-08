package pipeline;

import dao.ICyberSentinelService;
import entity.Analyst;
import entity.Incident;
import exception.AnalystNotFoundException;
import exception.IncidentNotFoundException;

import java.time.Duration;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * On-call paging fan-out. When a Critical incident is raised, the primary on-call analyst is paged on every
 * channel at once (one CompletableFuture per channel, joined with allOf). If nobody acknowledges within the
 * timeout, the secondary is paged the same way. The analyst who acknowledges gets the incident assigned.
 */
public class OnCallPager implements Consumer<Incident> {

    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("HH:mm:ss");
    private static final int LOG_SIZE = 6;

    private final ICyberSentinelService service;
    private final List<PagingChannel> channels;
    private final ExecutorService executor;
    private final Duration ackTimeout;
    private final int primaryAnalystId;
    private final int secondaryAnalystId;
    private final Map<Integer, Analyst> analysts;
    private final Deque<String> log = new ConcurrentLinkedDeque<>();
    private final Consumer<Incident> onAssigned;

    public OnCallPager(ICyberSentinelService service, List<PagingChannel> channels, ExecutorService executor,
                       Duration ackTimeout, int primaryAnalystId, int secondaryAnalystId) {
        this(service, channels, executor, ackTimeout, primaryAnalystId, secondaryAnalystId, i -> { });
    }

    /** @param onAssigned called with the updated incident after an acknowledging analyst is assigned */
    public OnCallPager(ICyberSentinelService service, List<PagingChannel> channels, ExecutorService executor,
                       Duration ackTimeout, int primaryAnalystId, int secondaryAnalystId, Consumer<Incident> onAssigned) {
        if (channels.size() < 2) {
            throw new IllegalArgumentException("Paging needs more than one channel");
        }
        this.service = service;
        this.channels = List.copyOf(channels);
        this.executor = executor;
        this.ackTimeout = ackTimeout;
        this.primaryAnalystId = primaryAnalystId;
        this.secondaryAnalystId = secondaryAnalystId;
        this.onAssigned = onAssigned;
        this.analysts = service.getAllAnalysts().stream()
                .collect(Collectors.toMap(Analyst::getAnalystId, Function.identity()));
    }

    /** Incident listener: pages asynchronously so the correlation worker is never blocked. */
    @Override
    public void accept(Incident incident) {
        if (incident.isCritical()) {
            CompletableFuture.runAsync(() -> page(incident), executor);
        }
    }

    /** Pages for one incident and waits for the outcome. Non-critical incidents are not paged. */
    public PagingOutcome page(Incident incident) {
        if (!incident.isCritical()) {
            return new PagingOutcome(incident.getIncidentId(), null, false);
        }
        for (int analystId : List.of(primaryAnalystId, secondaryAnalystId)) {
            Analyst analyst = analysts.get(analystId);
            if (analyst == null) {
                addLog("#" + incident.getIncidentId() + " on-call analyst " + analystId + " not found, skipping");
                continue;
            }
            List<PageResult> results = fanOut(analyst, incident);
            boolean acked = results.stream().anyMatch(PageResult::acknowledged);
            String via = results.stream().map(r -> r.channel() + (r.acknowledged() ? "(ack)" : "")).collect(Collectors.joining(","));
            addLog("#" + incident.getIncidentId() + " paged " + analyst.getFullName() + " via " + via
                    + (acked ? " -> ACK" : " -> no ack"));
            if (acked) {
                try {
                    onAssigned.accept(service.assignIncident(incident.getIncidentId(), analystId));
                } catch (IncidentNotFoundException | AnalystNotFoundException | IllegalStateException e) {
                    addLog("#" + incident.getIncidentId() + " could not be assigned: " + e.getMessage());
                }
                return new PagingOutcome(incident.getIncidentId(), analystId, analystId == secondaryAnalystId);
            }
            if (analystId == primaryAnalystId) {
                addLog("#" + incident.getIncidentId() + " ESCALATING to secondary on-call");
            }
        }
        addLog("#" + incident.getIncidentId() + " UNACKNOWLEDGED by primary and secondary");
        return new PagingOutcome(incident.getIncidentId(), null, true);
    }

    /** Sends on every channel concurrently and waits (up to the ack timeout) for all of them. */
    private List<PageResult> fanOut(Analyst analyst, Incident incident) {
        List<CompletableFuture<PageResult>> futures = channels.stream()
                .map(ch -> CompletableFuture.supplyAsync(() -> ch.send(analyst, incident), executor))
                .toList();
        try {
            CompletableFuture.allOf(futures.toArray(CompletableFuture[]::new))
                    .get(ackTimeout.toMillis(), TimeUnit.MILLISECONDS);
        } catch (TimeoutException | ExecutionException e) {
            // whatever has not answered by now counts as "no acknowledgement"
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        List<PageResult> results = new ArrayList<>();
        for (int i = 0; i < futures.size(); i++) {
            CompletableFuture<PageResult> f = futures.get(i);
            if (f.isDone() && !f.isCompletedExceptionally()) {
                results.add(f.join());
            } else {
                f.cancel(true);
                results.add(new PageResult(channels.get(i).name(), analyst.getAnalystId(), false));
            }
        }
        return results;
    }

    private void addLog(String line) {
        log.addFirst(LocalTime.now().format(TIME) + "  " + line);
        while (log.size() > LOG_SIZE) {
            log.pollLast();
        }
    }

    public List<String> recentLog() {
        return List.copyOf(log);
    }
}
