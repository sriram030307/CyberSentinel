package pipeline;

import entity.CorrelationRule;
import entity.LogSource;
import entity.SecurityEvent;
import entity.Severity;

import java.time.Clock;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;
import java.util.SplittableRandom;

/**
 * Simulates one log source (runs on its own virtual thread). Emits benign events at a randomised rate
 * (exponential inter-arrival times around the configured mean) and occasionally injects a multi-stage
 * attack built from one of the active rules, so correlation is exercised end to end.
 */
public class SecurityEventProducer implements Runnable {

    private record Benign(String type, Severity severity, String message) {
    }

    private record Step(String type, Severity severity, String message, boolean last) {
    }

    private static final List<Benign> BENIGN = List.of(
            new Benign("HEARTBEAT", Severity.LOW, "Agent heartbeat OK"),
            new Benign("CONN_ALLOWED", Severity.LOW, "TCP 10.0.%d.%d:443 allowed"),
            new Benign("DNS_QUERY", Severity.LOW, "DNS A lookup updates.vendor%d.com (%d)"),
            new Benign("LOGIN_SUCCESS", Severity.LOW, "User svc_app%d logged in from 10.1.0.%d"),
            new Benign("FILE_READ", Severity.LOW, "Read /srv/app/config%d.yml (%d bytes)"),
            new Benign("PROCESS_START", Severity.LOW, "Process java started pid %d%d"),
            new Benign("CONFIG_CHANGE", Severity.MEDIUM, "Policy rule %d modified by admin%d"));

    /** Gap between the steps of an injected attack (attacks are bursty). */
    private static final long ATTACK_STEP_GAP_NANOS = Duration.ofMillis(5).toNanos();

    private final LogSource source;
    private final EventBus bus;
    private final double ratePerSecond;
    private final double attackChance;
    private final List<CorrelationRule> attackRules;
    private final PipelineMetrics metrics;
    private final Clock clock;
    private final SplittableRandom random;
    private final Deque<Step> pendingAttack = new ArrayDeque<>();
    private volatile boolean running = true;

    public SecurityEventProducer(LogSource source, EventBus bus, double ratePerSecond, double attackChance,
                                 List<CorrelationRule> rules, PipelineMetrics metrics, Clock clock, long seed) {
        this.source = source.copy();
        this.bus = bus;
        this.ratePerSecond = ratePerSecond;
        this.attackChance = attackChance;
        this.attackRules = rules.stream().filter(CorrelationRule::isActive)
                .filter(CorrelationRule::evaluatesEventStream).toList();
        this.metrics = metrics;
        this.clock = clock;
        this.random = new SplittableRandom(seed);
    }

    @Override
    public void run() {
        long next = System.nanoTime();
        while (running && !Thread.currentThread().isInterrupted()) {
            next += pendingAttack.isEmpty() ? nextGapNanos() : ATTACK_STEP_GAP_NANOS;
            long wait = next - System.nanoTime();
            if (wait < -1_000_000_000L) {
                next = System.nanoTime();          // far behind schedule (e.g. back-pressure): don't burst to catch up
            } else if (wait > 0) {
                try {
                    Thread.sleep(Duration.ofNanos(wait));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
            try {
                emitOne();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    public void stop() {
        running = false;
    }

    public int getSourceId() {
        return source.getSourceId();
    }

    private void emitOne() throws InterruptedException {
        String type;
        Severity severity;
        String message;
        boolean finalStep = false;
        if (pendingAttack.isEmpty() && !attackRules.isEmpty() && random.nextDouble() < attackChance) {
            planAttack(attackRules.get(random.nextInt(attackRules.size())));
        }
        if (!pendingAttack.isEmpty()) {
            Step step = pendingAttack.pollFirst();
            type = step.type();
            severity = step.severity();
            message = step.message();
            finalStep = step.last();
        } else {
            Benign b = BENIGN.get(random.nextInt(BENIGN.size()));
            type = b.type();
            severity = b.severity();
            message = b.message().formatted(random.nextInt(1, 100), random.nextInt(1, 255));
        }
        SecurityEvent event = new SecurityEvent(0, source.getSourceId(), type, severity, message, LocalDateTime.now(clock));
        bus.publish(new EventEnvelope(event, source.getClientId(), System.nanoTime(), finalStep));
        if (finalStep) {
            metrics.recordAttackCompleted();
        }
    }

    /** Turns a rule into the event steps that satisfy it (polymorphic - no subtype checks). */
    private void planAttack(CorrelationRule rule) {
        List<String> steps = rule.matchingEventTypes();
        if (steps.isEmpty()) {
            return;
        }
        for (int i = 0; i < steps.size(); i++) {
            boolean last = i == steps.size() - 1;
            Severity sev = last ? (random.nextDouble() < 0.5 ? Severity.CRITICAL : Severity.HIGH) : Severity.MEDIUM;
            pendingAttack.add(new Step(steps.get(i), sev,
                    "[sim attack] " + rule.getRuleName() + " step " + (i + 1) + "/" + steps.size(), last));
        }
        metrics.recordAttackInjected();
    }

    /** Exponential inter-arrival time: a Poisson stream with the configured mean rate. */
    private long nextGapNanos() {
        double u = 1.0 - random.nextDouble();               // (0, 1]
        double seconds = -Math.log(u) / ratePerSecond;
        return (long) (Math.min(seconds, 10.0 / ratePerSecond) * 1_000_000_000L);
    }
}
