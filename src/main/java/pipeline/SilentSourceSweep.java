package pipeline;

import dao.CyberSentinelAnalytics;
import dao.ICyberSentinelService;
import entity.Incident;
import entity.LogSource;
import entity.SourceStatus;
import exception.LogSourceNotFoundException;

import java.time.Clock;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * Scheduled job (every 30 s by default): any Active source with no event in the last 5 minutes is marked
 * Offline and gets its own lower-severity "source went silent" incident.
 */
public class SilentSourceSweep implements Runnable {

    private final ICyberSentinelService service;
    private final SourceRegistry registry;
    private final CyberSentinelAnalytics analytics;
    private final Duration staleAfter;
    private final Clock clock;
    private final Integer silenceRuleId;
    private volatile int lastSweepCount;

    public SilentSourceSweep(ICyberSentinelService service, SourceRegistry registry, CyberSentinelAnalytics analytics,
                             Duration staleAfter, Clock clock, Integer silenceRuleId) {
        this.service = service;
        this.registry = registry;
        this.analytics = analytics;
        this.staleAfter = staleAfter;
        this.clock = clock;
        this.silenceRuleId = silenceRuleId;
    }

    public ScheduledFuture<?> schedule(ScheduledExecutorService scheduler, Duration period) {
        return scheduler.scheduleAtFixedRate(this, period.toMillis(), period.toMillis(), TimeUnit.MILLISECONDS);
    }

    @Override
    public void run() {
        try {
            sweepOnce();
        } catch (RuntimeException e) {
            // an exception would cancel all future runs of a scheduled task, so log and carry on
            System.err.println("[sweep] failed: " + e.getMessage());
        }
    }

    /** One sweep. Returns the "went silent" incidents it raised. */
    public List<Incident> sweepOnce() {
        List<LogSource> active = registry.all().stream().filter(s -> s.getStatus() == SourceStatus.ACTIVE).toList();
        List<LogSource> silent = analytics.getSilentSources(active, registry.lastEventTimes(), staleAfter,
                LocalDateTime.now(clock));
        List<Incident> raised = new ArrayList<>();
        for (LogSource s : silent) {
            try {
                if (silenceRuleId != null) {
                    raised.add(service.raiseSilentSourceIncident(s.getSourceId(), silenceRuleId));
                }
                registry.register(service.getLogSource(s.getSourceId()));
            } catch (LogSourceNotFoundException e) {
                System.err.println("[sweep] " + e.getMessage());
            }
        }
        lastSweepCount = silent.size();
        return raised;
    }

    public int lastSweepCount() {
        return lastSweepCount;
    }
}
