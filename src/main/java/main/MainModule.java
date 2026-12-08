package main;

import dao.CyberSentinelAnalytics;
import dao.CyberSentinelServiceImpl;
import dao.ICyberSentinelService;
import dao.InMemoryCyberSentinelService;
import entity.Analyst;
import entity.ClientIncidentCount;
import entity.CorrelationRule;
import entity.Incident;
import entity.LogSource;
import entity.SequenceRule;
import entity.Severity;
import entity.SourceStatus;
import entity.ThresholdRule;
import exception.AnalystNotFoundException;
import exception.DatabaseException;
import exception.IncidentNotFoundException;
import exception.LogSourceNotFoundException;
import exception.LogSourceOfflineException;
import pipeline.PipelineConfig;
import pipeline.SentinelPipeline;
import util.DBConnection;
import util.PropertyUtil;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Scanner;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * CyberSentinelApp - menu-driven console application.
 *
 * <p>On start-up it spins up the simulated pipeline, then refreshes a live text dashboard every few
 * seconds. Press ENTER to pause the dashboard and open the menu. All custom exceptions thrown by the
 * service layer are handled here; the console never crashes on bad input.</p>
 *
 * <pre>
 *   java -jar cybersentinel.jar               # MySQL (db.properties)
 *   java -jar cybersentinel.jar --in-memory   # no database, same pipeline
 *   java -jar cybersentinel.jar --no-simulation  # no simulated producers (evaluate the sample data)
 *   java -jar cybersentinel.jar --domain-demo # Sprint 2 domain-model demo
 * </pre>
 */
public class MainModule {

    private final SentinelPipeline pipeline;
    private final Scanner in;
    private final LiveDashboard dashboard;
    private final int refreshSeconds;
    private final boolean clearScreen;
    private volatile boolean live = true;

    public MainModule(SentinelPipeline pipeline, Scanner in, String mode, int refreshSeconds, boolean clearScreen) {
        this.pipeline = pipeline;
        this.in = in;
        this.dashboard = new LiveDashboard(pipeline, mode);
        this.refreshSeconds = refreshSeconds;
        this.clearScreen = clearScreen;
    }

    public static void main(String[] args) {
        List<String> flags = Arrays.asList(args);
        if (flags.contains("--domain-demo")) {
            DomainDemo.run(System.out);
            return;
        }
        boolean inMemory = flags.contains("--in-memory");
        boolean simulate = !flags.contains("--no-simulation");
        Properties app = PropertyUtil.loadOptional(PropertyUtil.APP_FILE);

        PipelineConfig config;
        try {
            config = PipelineConfig.fromProperties(app);
        } catch (IllegalArgumentException e) {
            System.out.println("Invalid app.properties: " + e.getMessage());
            return;
        }

        ICyberSentinelService service;
        try {
            service = inMemory ? InMemoryCyberSentinelService.withSampleData() : new CyberSentinelServiceImpl();
        } catch (DatabaseException e) {
            System.out.println("Could not start: " + e.getMessage());
            if (e.getCause() != null) {
                System.out.println("  cause: " + e.getCause().getClass().getSimpleName() + ": " + e.getCause().getMessage());
            }
            System.out.println("Check db.properties, make sure MySQL is running and the sql/ scripts have been run,");
            System.out.println("or start without a database:  --in-memory");
            return;
        }

        SentinelPipeline pipeline = new SentinelPipeline(service, config);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            pipeline.close();
            DBConnection.closeConnection();
        }));
        pipeline.start(simulate);

        int refresh = Integer.parseInt(app.getProperty("dashboard.refresh.seconds", "3").trim());
        boolean clear = Boolean.parseBoolean(app.getProperty("dashboard.clear.screen", "true").trim());
        new MainModule(pipeline, new Scanner(System.in), (inMemory ? "in-memory" : "MySQL") + (simulate ? "" : ", no simulation"), refresh, clear).run();

        System.out.println("Shutting down - flushing buffered events ...");
        pipeline.close();
        DBConnection.closeConnection();
        System.out.println("Goodbye.");
        System.exit(0);
    }

    // ---------------------------------------------------------------------
    // live dashboard + menu loop
    // ---------------------------------------------------------------------

    public void run() {
        ScheduledExecutorService refresher = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "dashboard");
            t.setDaemon(true);
            return t;
        });
        refresher.scheduleAtFixedRate(this::paint, 0, refreshSeconds, TimeUnit.SECONDS);
        try {
            while (true) {
                if (!in.hasNextLine()) {
                    return;                                   // stdin closed
                }
                in.nextLine();                                // ENTER pauses the live view
                live = false;
                if (!menu()) {
                    return;
                }
                live = true;
                paint();
            }
        } finally {
            refresher.shutdownNow();
        }
    }

    private void paint() {
        if (!live) {
            return;
        }
        try {
            String screen = dashboard.render(refreshSeconds);
            synchronized (System.out) {
                if (!live) {
                    return;
                }
                System.out.print(clearScreen ? "\033[H\033[2J" + screen : "\n" + screen);
                System.out.flush();
            }
        } catch (RuntimeException e) {
            System.out.println("[dashboard] " + e.getMessage());
        }
    }

    /** Returns false when the user chooses Exit. */
    private boolean menu() {
        while (true) {
            System.out.println();
            System.out.println("========== CyberSentinel Menu (pipeline keeps running) ==========");
            System.out.println(" 1. Assign incident to analyst        6. Register a new log source");
            System.out.println(" 2. Close incident                    7. Add / update a correlation rule");
            System.out.println(" 3. Evaluate correlation for source   8. Analytics");
            System.out.println(" 4. Suppress a log source             9. List incidents / analysts / sources / rules");
            System.out.println(" 5. Reactivate a log source          10. Back to live dashboard");
            System.out.println(" 0. Exit");
            String choice = prompt("Choose an option: ");
            if (choice == null) {
                return false;
            }
            try {
                switch (choice.trim()) {
                    case "1" -> assignIncident();
                    case "2" -> closeIncident();
                    case "3" -> evaluateCorrelation();
                    case "4" -> suppressSource();
                    case "5" -> reactivateSource();
                    case "6" -> registerSource();
                    case "7" -> updateRule();
                    case "8" -> analytics();
                    case "9" -> lists();
                    case "10", "" -> {
                        return true;
                    }
                    case "0" -> {
                        return false;
                    }
                    default -> System.out.println("Unknown option '" + choice + "'.");
                }
            } catch (IncidentNotFoundException | AnalystNotFoundException | LogSourceNotFoundException e) {
                System.out.println("Not found: " + e.getMessage());
            } catch (LogSourceOfflineException e) {
                System.out.println("Source offline: " + e.getMessage());
                System.out.println("  (reactivate it with option 5, or wait for it to send events again)");
            } catch (NumberFormatException e) {
                System.out.println("Invalid number: please enter digits only.");
            } catch (IllegalArgumentException | IllegalStateException e) {
                System.out.println("Rejected: " + e.getMessage());
            } catch (DatabaseException e) {
                System.out.println("Database error: " + e.getMessage());
            } catch (RuntimeException e) {
                System.out.println("Unexpected error: " + e);
            }
        }
    }

    // ---------------------------------------------------------------------
    // menu actions
    // ---------------------------------------------------------------------

    private void assignIncident() throws IncidentNotFoundException, AnalystNotFoundException {
        int incidentId = readInt("Incident ID: ");
        int analystId = readInt("Analyst ID: ");
        Incident i = pipeline.assignIncident(incidentId, analystId);
        System.out.println("Assigned: " + i);
    }

    private void closeIncident() throws IncidentNotFoundException {
        int incidentId = readInt("Incident ID: ");
        String notes = prompt("Resolution notes: ");
        Incident i = pipeline.closeIncident(incidentId, notes);
        System.out.println("Closed: " + i);
    }

    private void evaluateCorrelation() throws LogSourceNotFoundException, LogSourceOfflineException {
        int sourceId = readInt("Source ID: ");
        List<Incident> raised = pipeline.evaluateCorrelation(sourceId);
        if (raised.isEmpty()) {
            System.out.println("No rule matched the source's recent window - no incident raised.");
        } else {
            raised.forEach(i -> System.out.println("Raised: " + i));
        }
    }

    private void suppressSource() throws LogSourceNotFoundException {
        int sourceId = readInt("Source ID: ");
        String reason = prompt("Reason: ");
        System.out.println("Suppressed: " + pipeline.suppressLogSource(sourceId, reason));
    }

    private void reactivateSource() throws LogSourceNotFoundException {
        int sourceId = readInt("Source ID: ");
        System.out.println("Reactivated: " + pipeline.reactivateLogSource(sourceId));
    }

    private void registerSource() {
        int clientId = readInt("Client ID: ");
        String name = prompt("Source name: ");
        String type = prompt("Source type (Firewall / Server / Endpoint ...): ");
        LogSource s = pipeline.registerLogSource(new LogSource(0, clientId, name, type, SourceStatus.ACTIVE));
        System.out.println("Registered (producer started): " + s);
    }

    private void updateRule() {
        int ruleId = readInt("Rule ID (0 = new rule): ");
        String kind = prompt("Type - S = sequence, T = threshold: ").trim().toUpperCase();
        String name = prompt("Rule name: ");
        int window = readInt("Window (seconds): ");
        boolean active = !prompt("Active? (Y/n): ").trim().equalsIgnoreCase("n");
        CorrelationRule rule = switch (kind) {
            case "S" -> new SequenceRule(ruleId, name, window, active,
                    Arrays.stream(prompt("Steps, comma separated (e.g. PORT_SCAN,EXPLOIT_ATTEMPT): ").split(","))
                            .map(String::trim).toList());
            case "T" -> new ThresholdRule(ruleId, name, window, active,
                    prompt("Event type: "), readInt("Threshold count: "));
            default -> null;
        };
        if (rule == null) {
            System.out.println("Rule type must be S or T.");
            return;
        }
        System.out.println("Saved: " + pipeline.updateCorrelationRule(rule));
    }

    private void analytics() {
        CyberSentinelAnalytics a = pipeline.analytics();
        List<LogSource> sources = pipeline.sources();
        List<Incident> incidents = pipeline.service().getOpenIncidents();

        System.out.println("\n-- Sources by status --");
        for (SourceStatus st : SourceStatus.values()) {
            List<LogSource> match = a.getSourcesByStatus(sources, st);
            System.out.printf("  %-10s %2d  %s%n", st, match.size(),
                    match.stream().map(LogSource::getSourceId).toList());
        }
        System.out.println("-- Open incidents by severity --");
        Map<Severity, Long> bySeverity = a.getIncidentCountBySeverity(incidents);
        if (bySeverity.isEmpty()) {
            System.out.println("  (no open incidents)");
        }
        bySeverity.forEach((k, v) -> System.out.printf("  %-9s %d%n", k, v));

        Duration stale = pipeline.config().staleAfter();
        System.out.println("-- Sources silent for more than " + stale.toSeconds() + " s --");
        List<LogSource> silent = a.getSilentSources(sources, pipeline.registry().lastEventTimes(), stale, LocalDateTime.now());
        if (silent.isEmpty()) {
            System.out.println("  (none)");
        }
        silent.forEach(s -> System.out.println("  " + s));

        System.out.println("-- Top 5 most affected clients (open incidents) --");
        List<ClientIncidentCount> top = a.getMostAffectedClients(pipeline.clients(), incidents, 5);
        if (top.isEmpty()) {
            System.out.println("  (none)");
        }
        top.forEach(c -> System.out.printf("  %-28s %d%n", c.companyName(), c.openIncidents()));
    }

    private void lists() {
        String what = prompt("Show (I)ncidents open, (A)nalysts, (S)ources or (R)ules? ").trim().toUpperCase();
        switch (what) {
            case "I" -> pipeline.service().getOpenIncidents().forEach(i -> System.out.println("  " + i));
            case "A" -> pipeline.analysts().forEach((Analyst x) -> System.out.println("  " + x));
            case "S" -> pipeline.sources().forEach(s -> System.out.println("  " + s));
            case "R" -> pipeline.service().getAllCorrelationRules().forEach(r -> System.out.println("  " + r));
            default -> System.out.println("Unknown choice.");
        }
    }

    // ---------------------------------------------------------------------
    // input helpers
    // ---------------------------------------------------------------------

    private String prompt(String label) {
        System.out.print(label);
        System.out.flush();
        return in.hasNextLine() ? in.nextLine() : null;
    }

    private int readInt(String label) {
        String s = prompt(label);
        if (s == null) {
            throw new IllegalArgumentException("No input");
        }
        return Integer.parseInt(s.trim());
    }
}
