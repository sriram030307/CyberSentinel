package main;

import entity.Analyst;
import entity.Client;
import entity.CorrelationRule;
import entity.Incident;
import entity.IncidentStatus;
import entity.LogSource;
import entity.SecurityEvent;
import entity.SequenceRule;
import entity.Severity;
import entity.SilenceRule;
import entity.SourceStatus;
import entity.ThresholdRule;

import java.io.PrintStream;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

/**
 * Sprint 2 console demo of the domain model - no database needed.
 * Run with: java ... main.MainModule --domain-demo
 */
public final class DomainDemo {

    private DomainDemo() {
    }

    public static void run(PrintStream out) {
        out.println("=== CyberSentinel - Sprint 2 domain model demo (no database) ===\n");

        Client client = new Client(1, "Northwind Logistics");
        LogSource firewall = new LogSource(1, 1, "northwind-fw-01", "Firewall", SourceStatus.ACTIVE);
        Analyst analyst = new Analyst(1, "Arjun", "Mehta", "arjun.mehta@aegiscyber.com");
        out.println("Objects : " + client);
        out.println("          " + firewall);
        out.println("          " + analyst + "\n");

        // ---- polymorphism: one mixed list, one event stream ----------------
        List<CorrelationRule> rules = List.of(
                new ThresholdRule(1, "Brute Force Login", 60, true, "LOGIN_FAILED", 5),
                new SequenceRule(2, "Credential Compromise Chain", 120, true,
                        List.of("LOGIN_FAILED", "LOGIN_SUCCESS", "PRIV_ESCALATION")),
                new SequenceRule(6, "Ransomware Precursor", 120, true,
                        List.of("SHADOW_COPY_DELETE", "MASS_FILE_RENAME")),
                new SilenceRule(11, "Log Source Silent", 300, true));

        LocalDateTime t0 = LocalDateTime.of(2026, 11, 17, 21, 0);
        List<SecurityEvent> stream = new ArrayList<>();
        String[] types = {"LOGIN_FAILED", "LOGIN_FAILED", "LOGIN_FAILED", "LOGIN_FAILED", "LOGIN_FAILED",
                "LOGIN_SUCCESS", "DNS_QUERY", "PRIV_ESCALATION"};
        for (int i = 0; i < types.length; i++) {
            Severity sev = types[i].equals("PRIV_ESCALATION") ? Severity.CRITICAL : Severity.MEDIUM;
            stream.add(new SecurityEvent(i + 1, 1, types[i], sev, "demo event " + (i + 1), t0.plusSeconds(i * 6L)));
        }
        out.println("Event stream: " + stream.stream().map(SecurityEvent::getEventType).toList());
        out.println("\nEvaluating a mixed List<CorrelationRule> - the caller never checks the subtype:");
        for (CorrelationRule rule : rules) {
            out.printf("  %-10s %-30s %-70s -> %s%n", rule.getRuleType(), rule.getRuleName(),
                    rule.getPatternDescription(), rule.matches(stream) ? "MATCH" : "no match");
        }

        // ---- the same rule evaluated incrementally, event by event --------
        out.println("\nIncremental evaluation (one state object per source, updated per event):");
        CorrelationRule chain = rules.get(1);
        CorrelationRule.State state = chain.newState();
        for (SecurityEvent e : stream) {
            boolean fired = state.onEvent(e);
            out.printf("  %-16s -> %s%n", e.getEventType(), fired ? "RULE FIRED: " + chain.getRuleName() : "-");
        }

        // ---- encapsulated behaviour and business rules ---------------------
        out.println("\nIncident lifecycle:");
        Incident incident = new Incident(1, 1, 2, Severity.CRITICAL, t0.plusSeconds(43), IncidentStatus.OPEN, null);
        out.println("  raised    : " + incident + "  unacknowledged for "
                + incident.unacknowledgedFor(t0.plusMinutes(3)).toSeconds() + "s");
        incident.assignTo(analyst.getAnalystId());
        out.println("  assigned  : " + incident);
        incident.close("Account disabled, password reset, host isolated");
        out.println("  closed    : " + incident + "  notes='" + incident.getResolutionNotes() + "'");

        firewall.suppress("Vulnerability scan window 21:00-23:00");
        out.println("  suppressed: " + firewall + "  canRaiseIncidents=" + firewall.canRaiseIncidents());

        out.println("\nRule violations caught by setters / constructors:");
        tryRule(out, "Analyst with invalid email", () -> new Analyst(2, "Bad", "Email", "not-an-email"));
        tryRule(out, "Rule with zero-second window", () -> new ThresholdRule(3, "Bad", 0, true, "X", 3));
        tryRule(out, "Sequence rule with one step", () -> new SequenceRule(4, "Bad", 60, true, List.of("ONLY_ONE")));
        tryRule(out, "Event with no severity", () -> new SecurityEvent(1, 1, "HEARTBEAT", null, "x", t0));
        tryRule(out, "Unknown rule pattern", () -> CorrelationRule.fromDefinition(5, "Bad", "REGEX: .*", 60, true));
        tryRule(out, "Closing an incident twice", () -> incident.close("again"));
        tryRule(out, "Assigning a closed incident", () -> incident.assignTo(2));
        out.println("\n=== demo finished ===");
    }

    private static void tryRule(PrintStream out, String label, Runnable action) {
        try {
            action.run();
            out.printf("  %-30s -> accepted (unexpected)%n", label);
        } catch (IllegalArgumentException | IllegalStateException e) {
            out.printf("  %-30s -> %s: %s%n", label, e.getClass().getSimpleName(), e.getMessage());
        }
    }
}
