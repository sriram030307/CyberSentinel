package pipeline;

import dao.CyberSentinelAnalytics;
import dao.ICyberSentinelService;
import entity.Analyst;
import entity.Client;
import entity.CorrelationRule;
import entity.Incident;
import entity.LogSource;
import entity.SourceStatus;
import exception.AnalystNotFoundException;
import exception.IncidentNotFoundException;
import exception.LogSourceNotFoundException;
import exception.LogSourceOfflineException;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Wires the real-time pipeline together and owns its threads:
 * <pre>
 *  SecurityEventProducer x N  --(virtual threads)-->  EventBus (bounded, partitioned by source)
 *        --> CorrelationEngine workers --> service.ingestEvent / raiseIncident --> listeners (tracker, pager)
 *  ScheduledExecutorService: silent-source sweep (30 s), event batch flush (1 s)
 *  ThreatAggregator: per-client CompletableFutures for the dashboard
 * </pre>
 * The console goes through this facade so the live views stay in sync with the database.
 */
public class SentinelPipeline implements AutoCloseable {

    private final ICyberSentinelService service;
    private final PipelineConfig config;
    private final Clock clock;
    private final SourceRegistry registry;
    private final PipelineMetrics metrics = new PipelineMetrics();
    private final IncidentTracker tracker = new IncidentTracker();
    private final CyberSentinelAnalytics analytics = new CyberSentinelAnalytics();
    private final EventBus bus;
    private final CorrelationEngine engine;
    private final ExecutorService virtualThreads = Executors.newVirtualThreadPerTaskExecutor();
    private final ScheduledExecutorService scheduler;
    private final Map<Integer, SecurityEventProducer> producers = new ConcurrentHashMap<>();
    private final List<PagingChannel> channels;

    private ThreatAggregator aggregator;
    private OnCallPager pager;
    private SilentSourceSweep sweep;
    private Instant startedAt;
    private volatile boolean started;
    private volatile boolean simulate = true;

    public SentinelPipeline(ICyberSentinelService service, PipelineConfig config) {
        this(service, config, Clock.systemDefaultZone(), defaultChannels(config));
    }

    public SentinelPipeline(ICyberSentinelService service, PipelineConfig config, Clock clock, List<PagingChannel> channels) {
        this.service = service;
        this.config = config;
        this.clock = clock;
        this.channels = channels;
        this.registry = new SourceRegistry(clock);
        this.bus = new EventBus(config.workerCount(), config.queueCapacity());
        this.engine = new CorrelationEngine(service, registry, metrics, bus);
        AtomicInteger n = new AtomicInteger();
        this.scheduler = Executors.newScheduledThreadPool(2, r -> {
            Thread t = new Thread(r, "scheduler-" + n.incrementAndGet());
            t.setDaemon(true);
            return t;
        });
    }

    public static List<PagingChannel> defaultChannels(PipelineConfig config) {
        Random random = new Random();
        double p = config.pagerAckProbability();
        return List.of(
                new SimulatedPagingChannel("SMS", Duration.ofMillis(400), p, random),
                new SimulatedPagingChannel("Email", Duration.ofMillis(700), p * 0.5, random),
                new SimulatedPagingChannel("Slack", Duration.ofMillis(250), p, random));
    }

    public void start() {
        start(true);
    }

    /** @param simulate false = start the workers, sweep and dashboard but no simulated producers */
    public synchronized void start(boolean simulate) {
        if (started) {
            return;
        }
        List<CorrelationRule> rules = service.getAllCorrelationRules();
        engine.updateRules(rules);
        registry.registerAll(service.getAllLogSources());
        registry.startSilenceTimers();
        tracker.loadAll(service.getOpenIncidents());

        Integer silenceRuleId = rules.stream().filter(CorrelationRule::isActive)
                .filter(r -> !r.evaluatesEventStream()).map(CorrelationRule::getRuleId).findFirst().orElse(null);
        sweep = new SilentSourceSweep(service, registry, analytics, config.staleAfter(), clock, silenceRuleId);
        aggregator = new ThreatAggregator(metrics, tracker, virtualThreads);
        pager = new OnCallPager(service, channels, virtualThreads, config.pagerAckTimeout(),
                config.primaryAnalystId(), config.secondaryAnalystId(), tracker::upsert);

        service.addIncidentListener(tracker::upsert);
        service.addIncidentListener(pager);

        engine.start();
        sweep.schedule(scheduler, config.sweepPeriod());
        long flush = config.flushPeriod().toMillis();
        scheduler.scheduleAtFixedRate(this::flushQuietly, flush, flush, TimeUnit.MILLISECONDS);

        this.simulate = simulate;
        if (simulate) {
            for (LogSource s : registry.all()) {
                if (s.getStatus() != SourceStatus.OFFLINE && !config.silentSourceIds().contains(s.getSourceId())) {
                    startProducer(s);
                }
            }
        }
        startedAt = Instant.now();
        started = true;
    }

    private void startProducer(LogSource source) {
        SecurityEventProducer p = new SecurityEventProducer(source, bus, config.eventsPerSourcePerSecond(),
                config.attackChancePerEvent(), engine.activeRules(), metrics, clock, source.getSourceId() * 7919L + System.nanoTime());
        producers.put(source.getSourceId(), p);
        Thread.ofVirtual().name("producer-" + source.getSourceId()).start(p);
    }

    private void flushQuietly() {
        try {
            service.flushEvents();
        } catch (RuntimeException e) {
            System.err.println("[flush] " + e.getMessage());
        }
    }

    /** Stops producers, drains the queues, flushes buffered events and shuts every pool down. */
    public synchronized void stopProducers() {
        producers.values().forEach(SecurityEventProducer::stop);
    }

    @Override
    public synchronized void close() {
        if (!started) {
            return;
        }
        stopProducers();
        try {
            Thread.sleep(100);           // let producers finish the event they are emitting
            engine.stop();               // drains the queues
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        scheduler.shutdownNow();
        flushQuietly();
        virtualThreads.shutdownNow();
        started = false;
    }

    // ---- console operations (keep the live views in sync) -------------------

    public Incident assignIncident(int incidentId, int analystId) throws IncidentNotFoundException, AnalystNotFoundException {
        Incident i = service.assignIncident(incidentId, analystId);
        tracker.upsert(i);
        return i;
    }

    public Incident closeIncident(int incidentId, String notes) throws IncidentNotFoundException {
        Incident i = service.closeIncident(incidentId, notes);
        tracker.upsert(i);
        return i;
    }

    public List<Incident> evaluateCorrelation(int sourceId) throws LogSourceNotFoundException, LogSourceOfflineException {
        return service.evaluateCorrelation(sourceId);
    }

    public LogSource suppressLogSource(int sourceId, String reason) throws LogSourceNotFoundException {
        LogSource s = service.suppressLogSource(sourceId, reason);
        registry.register(s);
        return s;
    }

    public LogSource reactivateLogSource(int sourceId) throws LogSourceNotFoundException {
        LogSource s = service.reactivateLogSource(sourceId);
        registry.register(s);
        if (started && simulate && !producers.containsKey(sourceId)) {
            startProducer(s);
        }
        return s;
    }

    public LogSource registerLogSource(LogSource source) {
        LogSource s = service.registerLogSource(source);
        registry.register(s);
        registry.touch(s.getSourceId());
        if (started && simulate) {
            startProducer(s);
        }
        return s;
    }

    public CorrelationRule updateCorrelationRule(CorrelationRule rule) {
        CorrelationRule r = service.updateCorrelationRule(rule);
        engine.updateRules(service.getAllCorrelationRules());
        return r;
    }

    // ---- dashboard data ------------------------------------------------------

    public List<ClientThreatSummary> clientSummaries() {
        return aggregator.aggregate(service.getAllClients());
    }

    public List<Incident> recentIncidents(int n) {
        return tracker.mostRecent(n);
    }

    public List<String> pagingLog() {
        return pager == null ? List.of() : pager.recentLog();
    }

    public List<Analyst> analysts() {
        return service.getAllAnalysts();
    }

    public List<Client> clients() {
        return service.getAllClients();
    }

    public List<LogSource> sources() {
        return registry.all();
    }

    public Duration uptime() {
        return startedAt == null ? Duration.ZERO : Duration.between(startedAt, Instant.now());
    }

    public PipelineMetrics metrics() {
        return metrics;
    }

    public IncidentTracker tracker() {
        return tracker;
    }

    public SourceRegistry registry() {
        return registry;
    }

    public CyberSentinelAnalytics analytics() {
        return analytics;
    }

    public EventBus bus() {
        return bus;
    }

    public int producerCount() {
        return producers.size();
    }

    public PipelineConfig config() {
        return config;
    }

    public ICyberSentinelService service() {
        return service;
    }
}
