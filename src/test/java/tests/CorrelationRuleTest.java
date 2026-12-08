package tests;

import entity.CorrelationRule;
import entity.SecurityEvent;
import entity.SequenceRule;
import entity.SilenceRule;
import entity.ThresholdRule;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static tests.TestData.event;

/** Rule hierarchy: polymorphism, window boundaries, incremental state. */
class CorrelationRuleTest {

    @Test
    @DisplayName("TC07 - a mixed List<CorrelationRule> evaluates one stream, each rule with its own logic")
    void tc07_mixedRuleList_eachRuleAppliesItsOwnLogic() {
        List<CorrelationRule> rules = List.of(
                new ThresholdRule(1, "Brute Force Login", 60, true, "LOGIN_FAILED", 5),
                new SequenceRule(2, "Credential Compromise Chain", 120, true,
                        List.of("LOGIN_FAILED", "LOGIN_SUCCESS", "PRIV_ESCALATION")),
                new SequenceRule(3, "Ransomware Precursor", 120, true, List.of("SHADOW_COPY_DELETE", "MASS_FILE_RENAME")),
                new SilenceRule(4, "Log Source Silent", 300, true));
        // 3 failures (below the threshold of 5) then the full credential chain
        List<SecurityEvent> stream = List.of(event("LOGIN_FAILED", 0), event("LOGIN_FAILED", 5),
                event("LOGIN_FAILED", 10), event("LOGIN_SUCCESS", 20), event("PRIV_ESCALATION", 30));

        // the caller never inspects the subtype - it just calls matches()
        Map<String, Boolean> result = rules.stream()
                .collect(Collectors.toMap(CorrelationRule::getRuleName, r -> r.matches(stream)));

        assertEquals(Map.of("Brute Force Login", false, "Credential Compromise Chain", true,
                "Ransomware Precursor", false, "Log Source Silent", false), result);
    }

    @ParameterizedTest(name = "last step {0}s after the first, window 120s -> fires = {1}")
    @CsvSource({"30, true", "119, true", "120, true", "121, false", "600, false"})
    @DisplayName("Data-driven window boundary for a sequence rule (inclusive at exactly the window)")
    void sequenceWindowBoundary(long lastStepAfterSeconds, boolean expected) {
        SequenceRule rule = TestData.credentialChain();
        List<SecurityEvent> stream = List.of(event("LOGIN_FAILED", 0), event("LOGIN_SUCCESS", 10),
                event("PRIV_ESCALATION", lastStepAfterSeconds));
        assertEquals(expected, rule.matches(stream));
    }

    @ParameterizedTest(name = "{0} failures within 60s -> fires = {1}")
    @CsvSource({"3, false", "4, false", "5, true", "8, true"})
    @DisplayName("Data-driven threshold count boundary")
    void thresholdCountBoundary(int failures, boolean expected) {
        List<SecurityEvent> stream = new ArrayList<>();
        for (int i = 0; i < failures; i++) {
            stream.add(event("LOGIN_FAILED", i * 5L));
        }
        assertEquals(expected, TestData.bruteForce().matches(stream));
    }

    @Test
    void sequenceOutOfOrder_doesNotMatch() {
        List<SecurityEvent> stream = List.of(event("PRIV_ESCALATION", 0), event("LOGIN_SUCCESS", 5), event("LOGIN_FAILED", 10));
        assertFalse(TestData.credentialChain().matches(stream));
    }

    @Test
    void sequenceWithNoiseBetweenSteps_stillMatches() {
        List<SecurityEvent> stream = List.of(event("LOGIN_FAILED", 0), event("DNS_QUERY", 1), event("HEARTBEAT", 2),
                event("LOGIN_SUCCESS", 3), event("FILE_READ", 4), event("PRIV_ESCALATION", 5));
        assertTrue(TestData.credentialChain().matches(stream));
    }

    @Test
    void sequenceRestartsFromALaterFirstStep_whenTheEarlierOneExpires() {
        // the first LOGIN_FAILED is too old, but a later one starts a partial match that completes in time
        List<SecurityEvent> stream = List.of(event("LOGIN_FAILED", 0), event("LOGIN_FAILED", 200),
                event("LOGIN_SUCCESS", 250), event("PRIV_ESCALATION", 300));
        assertTrue(TestData.credentialChain().matches(stream));
    }

    @Test
    void incrementalState_firesOnTheCompletingEventOnly() {
        CorrelationRule.State state = TestData.credentialChain().newState();
        assertFalse(state.onEvent(event("LOGIN_FAILED", 0)));
        assertFalse(state.onEvent(event("LOGIN_SUCCESS", 10)));
        assertTrue(state.onEvent(event("PRIV_ESCALATION", 20)));
        assertFalse(state.onEvent(event("PRIV_ESCALATION", 21)), "state resets after firing");
    }

    @Test
    void inactiveRule_neverMatches() {
        ThresholdRule rule = TestData.bruteForce();
        rule.setActive(false);
        List<SecurityEvent> stream = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            stream.add(event("LOGIN_FAILED", i));
        }
        assertFalse(rule.matches(stream));
    }

    @Test
    void fromDefinition_buildsTheRightSubtypeFromAPattern() {
        CorrelationRule seq = CorrelationRule.fromDefinition(2, "Chain", "SEQUENCE: a -> b -> c", 120, true);
        CorrelationRule thr = CorrelationRule.fromDefinition(1, "Brute", "THRESHOLD: 5 x login_failed", 60, true);
        CorrelationRule sil = CorrelationRule.fromDefinition(3, "Silent", "SILENCE: no events", 300, true);

        assertInstanceOf(SequenceRule.class, seq);
        assertEquals(List.of("A", "B", "C"), ((SequenceRule) seq).getSteps());
        assertInstanceOf(ThresholdRule.class, thr);
        assertEquals(5, ((ThresholdRule) thr).getThreshold());
        assertEquals("THRESHOLD: 5 x LOGIN_FAILED", thr.getPatternDescription());
        assertInstanceOf(SilenceRule.class, sil);
        assertFalse(sil.evaluatesEventStream());
    }

    @Test
    void fromDefinition_rejectsUnknownPattern() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> CorrelationRule.fromDefinition(1, "Bad", "REGEX: .*", 60, true));
        assertTrue(e.getMessage().startsWith("Unknown rule pattern"));
    }
}
