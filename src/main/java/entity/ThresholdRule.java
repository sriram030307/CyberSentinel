package entity;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayDeque;
import java.util.Collections;
import java.util.Deque;
import java.util.List;

/**
 * Fires when at least {@code threshold} events of {@code eventType} arrive within WindowSeconds.
 * Pattern text: {@code THRESHOLD: 5 x LOGIN_FAILED}
 */
public class ThresholdRule extends CorrelationRule {

    private String eventType;
    private int threshold = 1;

    public ThresholdRule() {
    }

    public ThresholdRule(int ruleId, String ruleName, int windowSeconds, boolean active, String eventType, int threshold) {
        super(ruleId, ruleName, windowSeconds, active);
        this.eventType = Checks.eventType(eventType, "Threshold event type");
        this.threshold = Checks.requirePositive(threshold, "Threshold");
        refreshPattern();
    }

    public String getEventType() {
        return eventType;
    }

    public void setEventType(String eventType) {
        this.eventType = Checks.eventType(eventType, "Threshold event type");
        refreshPattern();
    }

    public int getThreshold() {
        return threshold;
    }

    public void setThreshold(int threshold) {
        this.threshold = Checks.requirePositive(threshold, "Threshold");
        if (eventType != null) {
            refreshPattern();
        }
    }

    @Override
    public String getRuleType() {
        return "Threshold";
    }

    @Override
    public List<String> matchingEventTypes() {
        return Collections.nCopies(threshold, eventType);
    }

    @Override
    protected String patternPrefix() {
        return "THRESHOLD";
    }

    @Override
    protected String buildPattern() {
        return "THRESHOLD: " + threshold + " x " + eventType;
    }

    @Override
    protected void applyPattern(String body) {
        String[] parts = body.split("(?i)\\s*x\\s+", 2);
        if (parts.length != 2) {
            throw new IllegalArgumentException("Threshold pattern must look like 'THRESHOLD: 5 x EVENT_TYPE'");
        }
        int count;
        try {
            count = Integer.parseInt(parts[0].trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Threshold count '" + parts[0].trim() + "' is not a number", e);
        }
        this.eventType = Checks.eventType(parts[1], "Threshold event type");
        this.threshold = Checks.requirePositive(count, "Threshold");
    }

    @Override
    public State newState() {
        return new ThresholdState(eventType, threshold, getWindow());
    }

    /** Sliding window of matching timestamps; old ones are evicted from the front. Amortised O(1). */
    private static final class ThresholdState implements State {
        private final String eventType;
        private final int threshold;
        private final Duration window;
        private final Deque<LocalDateTime> hits = new ArrayDeque<>();

        ThresholdState(String eventType, int threshold, Duration window) {
            this.eventType = eventType;
            this.threshold = threshold;
            this.window = window;
        }

        @Override
        public boolean onEvent(SecurityEvent event) {
            if (!eventType.equals(event.getEventType())) {
                return false;
            }
            LocalDateTime t = event.getOccurredAt();
            hits.addLast(t);
            while (!hits.isEmpty() && Duration.between(hits.peekFirst(), t).compareTo(window) > 0) {
                hits.pollFirst();
            }
            if (hits.size() >= threshold) {
                hits.clear();   // reset so one burst raises one incident
                return true;
            }
            return false;
        }
    }
}
