package dao;

import entity.Client;
import entity.ClientIncidentCount;
import entity.Incident;
import entity.LogSource;
import entity.Severity;
import entity.SourceStatus;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * In-memory analytics (Section 4.3). Pure functions over collections - no database access.
 * Every method tolerates null / empty input and returns an empty, unmodifiable result for it.
 */
public class CyberSentinelAnalytics {

    /** Filters the sources by status. */
    public List<LogSource> getSourcesByStatus(Collection<LogSource> sources, SourceStatus status) {
        if (sources == null || sources.isEmpty() || status == null) {
            return List.of();
        }
        return sources.stream()
                .filter(s -> s.getStatus() == status)
                .toList();
    }

    /** Groups incidents by severity and counts each group. Ordered Low -> Critical; empty groups omitted. */
    public Map<Severity, Long> getIncidentCountBySeverity(Collection<Incident> incidents) {
        if (incidents == null || incidents.isEmpty()) {
            return Map.of();
        }
        Map<Severity, Long> counts = incidents.stream()
                .collect(Collectors.groupingBy(Incident::getSeverity,
                        () -> new EnumMap<>(Severity.class), Collectors.counting()));
        return Collections.unmodifiableMap(counts);
    }

    /**
     * Returns the sources whose last event is older than {@code now - staleAfter}, or that have never
     * sent an event. Suppressed sources are ignored: silence from a suppressed source is expected.
     */
    public List<LogSource> getSilentSources(Collection<LogSource> sources, Map<Integer, LocalDateTime> lastEventTime,
                                            Duration staleAfter, LocalDateTime now) {
        if (sources == null || sources.isEmpty() || staleAfter == null || now == null) {
            return List.of();
        }
        Map<Integer, LocalDateTime> seen = lastEventTime == null ? Map.of() : lastEventTime;
        LocalDateTime cutoff = now.minus(staleAfter);
        return sources.stream()
                .filter(s -> s.getStatus() != SourceStatus.SUPPRESSED)
                .filter(s -> {
                    LocalDateTime last = seen.get(s.getSourceId());
                    return last == null || last.isBefore(cutoff);
                })
                .toList();
    }

    /** Same as above, evaluated against the current time. */
    public List<LogSource> getSilentSources(Collection<LogSource> sources, Map<Integer, LocalDateTime> lastEventTime,
                                            Duration staleAfter) {
        return getSilentSources(sources, lastEventTime, staleAfter, LocalDateTime.now());
    }

    /**
     * Groups OPEN (not closed) incidents by client, counts them, sorts by count descending and returns the
     * top N as immutable value objects. Ties are broken by ClientID ascending so the result is stable.
     */
    public List<ClientIncidentCount> getMostAffectedClients(Collection<Client> clients, Collection<Incident> incidents,
                                                            int topN) {
        if (clients == null || clients.isEmpty() || incidents == null || incidents.isEmpty() || topN <= 0) {
            return List.of();
        }
        Map<Integer, Client> byId = clients.stream()
                .collect(Collectors.toMap(Client::getClientId, Function.identity(), (a, b) -> a));
        Map<Integer, Long> openCounts = incidents.stream()
                .filter(Incident::isOpen)
                .filter(i -> byId.containsKey(i.getClientId()))
                .collect(Collectors.groupingBy(Incident::getClientId, Collectors.counting()));
        return openCounts.entrySet().stream()
                .map(e -> new ClientIncidentCount(e.getKey(), byId.get(e.getKey()).getCompanyName(), e.getValue()))
                .sorted(Comparator.comparingLong(ClientIncidentCount::openIncidents).reversed()
                        .thenComparingInt(ClientIncidentCount::clientId))
                .limit(topN)
                .toList();
    }
}
