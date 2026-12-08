package tests;

import dao.InMemoryCyberSentinelService;
import entity.CorrelationRule;
import entity.LogSource;
import entity.SecurityEvent;
import entity.SequenceRule;
import entity.Severity;
import entity.SilenceRule;
import entity.SourceStatus;
import entity.ThresholdRule;
import pipeline.EventEnvelope;

import java.time.LocalDateTime;
import java.util.List;

/** Shared fixtures. Rule 1 = brute force threshold, rule 2 = credential chain sequence, rule 3 = silence. */
final class TestData {

    static final LocalDateTime T0 = LocalDateTime.of(2026, 11, 17, 21, 0, 0);
    static final int CLIENT = 1;
    static final int SOURCE = 1;
    static final int BRUTE_FORCE_RULE = 1;
    static final int CHAIN_RULE = 2;
    static final int SILENCE_RULE = 3;

    private TestData() {
    }

    static ThresholdRule bruteForce() {
        return new ThresholdRule(0, "Brute Force Login", 60, true, "LOGIN_FAILED", 5);
    }

    static SequenceRule credentialChain() {
        return new SequenceRule(0, "Credential Compromise Chain", 120, true,
                List.of("LOGIN_FAILED", "LOGIN_SUCCESS", "PRIV_ESCALATION"));
    }

    /** One client, two active sources, the three rules above and two analysts. */
    static InMemoryCyberSentinelService service() {
        InMemoryCyberSentinelService s = new InMemoryCyberSentinelService();
        s.addClient("Northwind Logistics");
        s.registerLogSource(new LogSource(0, CLIENT, "northwind-fw-01", "Firewall", SourceStatus.ACTIVE));
        s.registerLogSource(new LogSource(0, CLIENT, "northwind-srv-02", "Server", SourceStatus.ACTIVE));
        s.updateCorrelationRule(bruteForce());
        s.updateCorrelationRule(credentialChain());
        s.updateCorrelationRule(new SilenceRule(0, "Log Source Silent", 300, true));
        s.addAnalyst("Arjun", "Mehta", "arjun.mehta@aegiscyber.com");
        s.addAnalyst("Priya", "Raman", "priya.raman@aegiscyber.com");
        return s;
    }

    static List<CorrelationRule> rules() {
        return List.of(bruteForce(), credentialChain());
    }

    static SecurityEvent event(String type, long secondsAfterT0) {
        return event(SOURCE, type, Severity.MEDIUM, secondsAfterT0);
    }

    static SecurityEvent event(int sourceId, String type, Severity severity, long secondsAfterT0) {
        return new SecurityEvent(0, sourceId, type, severity, "test " + type, T0.plusSeconds(secondsAfterT0));
    }

    static EventEnvelope envelope(SecurityEvent e) {
        return new EventEnvelope(e, CLIENT, System.nanoTime(), false);
    }
}
