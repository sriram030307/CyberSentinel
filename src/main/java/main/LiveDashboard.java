package main;

import entity.Client;
import entity.CorrelationRule;
import entity.Incident;
import entity.LogSource;
import entity.SourceStatus;
import pipeline.ClientThreatSummary;
import pipeline.LatencyStats;
import pipeline.PipelineMetrics;
import pipeline.SentinelPipeline;

import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

/** Builds the text of the live SOC dashboard (Section 4.8). */
public class LiveDashboard {

    private static final DateTimeFormatter TS = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final DateTimeFormatter HMS = DateTimeFormatter.ofPattern("HH:mm:ss");
    private static final String LINE = "-".repeat(96);

    private final SentinelPipeline pipeline;
    private final String mode;

    public LiveDashboard(SentinelPipeline pipeline, String mode) {
        this.pipeline = pipeline;
        this.mode = mode;
    }

    public String render(int refreshSeconds) {
        PipelineMetrics m = pipeline.metrics();
        LatencyStats lat = m.latency().snapshot();
        List<LogSource> sources = pipeline.sources();
        long active = sources.stream().filter(s -> s.getStatus() == SourceStatus.ACTIVE).count();
        long offline = sources.stream().filter(s -> s.getStatus() == SourceStatus.OFFLINE).count();
        long suppressed = sources.stream().filter(s -> s.getStatus() == SourceStatus.SUPPRESSED).count();
        Map<Integer, String> clientNames = pipeline.clients().stream()
                .collect(Collectors.toMap(Client::getClientId, Client::getCompanyName));
        Map<Integer, CorrelationRule> rules = pipeline.service().getAllCorrelationRules().stream()
                .collect(Collectors.toMap(CorrelationRule::getRuleId, Function.identity()));

        StringBuilder sb = new StringBuilder();
        sb.append("=== CyberSentinel SOC Dashboard ===   ").append(LocalDateTime.now().format(TS))
                .append("   uptime ").append(format(pipeline.uptime())).append("   [").append(mode).append("]\n");
        sb.append(LINE).append('\n');
        sb.append(String.format("Throughput : %,10.1f events/s   Total ingested: %,d   Rejected: %,d   Queue backlog: %,d%n",
                m.throughputSinceLastCall(), m.totalEvents(), m.rejectedEvents(), pipeline.bus().backlog()));
        sb.append(String.format("Sources    : %d active / %d offline / %d suppressed   Producers: %d   "
                        + "Attacks injected: %d   Incidents raised live: %d%n",
                active, offline, suppressed, pipeline.producerCount(), m.attacksInjected(), m.incidentsRaised()));
        sb.append(String.format("Latency    : attack -> incident  last %.1f ms   avg %.1f ms   p99 %.1f ms   max %.1f ms"
                + "   (target < 10,000 ms, n=%d)%n", lat.lastMs(), lat.avgMs(), lat.p99Ms(), lat.maxMs(), lat.count()));
        sb.append(LINE).append('\n');

        sb.append(String.format("%-28s %10s %12s %14s%n", "CLIENT", "OPEN INC", "EVENTS/S", "TOTAL EVENTS"));
        for (ClientThreatSummary c : pipeline.clientSummaries()) {
            sb.append(String.format("%-28s %10d %12.1f %,14d%n", trim(c.companyName(), 28), c.openIncidents(),
                    c.eventsPerSecond(), c.totalEvents()));
        }
        sb.append(LINE).append('\n');

        sb.append("5 MOST RECENT INCIDENTS\n");
        sb.append(String.format("%-6s %-22s %-28s %-9s %-9s %-9s %s%n",
                "ID", "CLIENT", "RULE", "SEVERITY", "STATUS", "RAISED", "UNACKNOWLEDGED"));
        LocalDateTime now = LocalDateTime.now();
        List<Incident> recent = pipeline.recentIncidents(5);
        if (recent.isEmpty()) {
            sb.append("  (none yet)\n");
        }
        for (Incident i : recent) {
            CorrelationRule rule = rules.get(i.getRuleId());
            String unacked = i.isAcknowledged()
                    ? "ack'd by analyst " + i.getAssignedAnalystId()
                    : format(i.unacknowledgedFor(now));
            if (!i.isOpen()) {
                unacked = "closed";
            }
            sb.append(String.format("%-6d %-22s %-28s %-9s %-9s %-9s %s%n", i.getIncidentId(),
                    trim(clientNames.getOrDefault(i.getClientId(), "?"), 22),
                    trim(rule == null ? "rule " + i.getRuleId() : rule.getRuleName(), 28),
                    i.getSeverity(), i.getStatus(), i.getRaisedAt().format(HMS), unacked));
        }
        sb.append(LINE).append('\n');
        List<String> pages = pipeline.pagingLog();
        sb.append("ON-CALL PAGING (Critical incidents)\n");
        if (pages.isEmpty()) {
            sb.append("  (no pages yet)\n");
        }
        pages.forEach(p -> sb.append("  ").append(p).append('\n'));
        sb.append(LINE).append('\n');
        sb.append("Press ENTER for the menu (assign / close an incident and more). Refreshes every ")
                .append(refreshSeconds).append(" s.\n");
        return sb.toString();
    }

    static String format(Duration d) {
        long s = Math.max(0, d.toSeconds());
        return String.format("%02d:%02d:%02d", s / 3600, (s % 3600) / 60, s % 60);
    }

    static String trim(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max - 1) + "~";
    }
}
