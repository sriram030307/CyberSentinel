package entity;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Fires when the configured event types occur <b>in order</b> (other events may appear in between)
 * and the last step lands within WindowSeconds of the first.
 * Pattern text: {@code SEQUENCE: LOGIN_FAILED -> LOGIN_SUCCESS -> PRIV_ESCALATION}
 */
public class SequenceRule extends CorrelationRule {

    private List<String> steps = List.of();

    public SequenceRule() {
    }

    public SequenceRule(int ruleId, String ruleName, int windowSeconds, boolean active, List<String> steps) {
        super(ruleId, ruleName, windowSeconds, active);
        setSteps(steps);
    }

    public List<String> getSteps() {
        return steps;
    }

    public void setSteps(List<String> steps) {
        if (steps == null || steps.size() < 2) {
            throw new IllegalArgumentException("A sequence rule needs at least 2 steps");
        }
        List<String> normalised = new ArrayList<>();
        for (String s : steps) {
            normalised.add(Checks.eventType(s, "Sequence step"));
        }
        this.steps = List.copyOf(normalised);
        refreshPattern();
    }

    @Override
    public String getRuleType() {
        return "Sequence";
    }

    @Override
    public List<String> matchingEventTypes() {
        return steps;
    }

    @Override
    protected String patternPrefix() {
        return "SEQUENCE";
    }

    @Override
    protected String buildPattern() {
        return "SEQUENCE: " + String.join(" -> ", steps);
    }

    @Override
    protected void applyPattern(String body) {
        setSteps(Arrays.stream(body.split("->")).map(String::trim).toList());
    }

    @Override
    public State newState() {
        return new SequenceState(steps, getWindow());
    }

    /**
     * Incremental matcher. {@code progressStart[i]} holds the start time of the most recent partial
     * match that has already matched steps 0..i-1. Keeping only the latest start per position is enough:
     * a later start always leaves more of the window for the remaining steps. Memory is O(steps).
     */
    private static final class SequenceState implements State {
        private final List<String> steps;
        private final Duration window;
        private final LocalDateTime[] progressStart;

        SequenceState(List<String> steps, Duration window) {
            this.steps = steps;
            this.window = window;
            this.progressStart = new LocalDateTime[steps.size()];
        }

        @Override
        public boolean onEvent(SecurityEvent event) {
            LocalDateTime t = event.getOccurredAt();
            String type = event.getEventType();
            int n = steps.size();

            // 1. expire partial matches that started too long ago
            for (int i = 1; i < n; i++) {
                if (progressStart[i] != null && Duration.between(progressStart[i], t).compareTo(window) > 0) {
                    progressStart[i] = null;
                }
            }
            // 2. advance, walking backwards so one event never fills two consecutive steps
            for (int i = n - 1; i >= 1; i--) {
                if (progressStart[i] != null && steps.get(i).equals(type)) {
                    if (i == n - 1) {
                        Arrays.fill(progressStart, null);
                        return true;
                    }
                    if (progressStart[i + 1] == null || progressStart[i].isAfter(progressStart[i + 1])) {
                        progressStart[i + 1] = progressStart[i];
                    }
                }
            }
            // 3. this event may start a new partial match
            if (steps.get(0).equals(type)) {
                progressStart[1] = t;
            }
            return false;
        }
    }
}
