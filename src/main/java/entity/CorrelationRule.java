package entity;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * An attack-pattern rule. Maps to the CorrelationRule table.
 *
 * <p>Abstract base of the rule hierarchy: {@link SequenceRule} (events must occur in order) and
 * {@link ThresholdRule} (N events of a type within the window). {@link SilenceRule} represents the
 * "log source went silent" condition raised by the scheduled sweep.</p>
 *
 * <p>Every rule evaluates <b>incrementally</b>: {@link #newState()} creates a small per-source state
 * object and {@link State#onEvent(SecurityEvent)} updates it in O(steps) per event, so correlation never
 * re-scans history. {@link #matches(List)} replays a list through the same state, so the batch path
 * (EvaluateCorrelation) and the streaming path (pipeline) share exactly one implementation.</p>
 *
 * <p>The subtype and its parameters live in PatternDescription, e.g.
 * {@code SEQUENCE: PORT_SCAN -> EXPLOIT_ATTEMPT} or {@code THRESHOLD: 5 x LOGIN_FAILED}.</p>
 */
public abstract class CorrelationRule {

    /** Incremental, per-source evaluation state of one rule. Not thread-safe: one owner thread. */
    public interface State {
        /** Feeds the next event; returns true when this event completes the pattern. */
        boolean onEvent(SecurityEvent event);
    }

    private int ruleId;
    private String ruleName;
    private String patternDescription;
    private int windowSeconds = 60;
    private boolean active = true;

    protected CorrelationRule() {
    }

    protected CorrelationRule(int ruleId, String ruleName, int windowSeconds, boolean active) {
        setRuleId(ruleId);
        setRuleName(ruleName);
        setWindowSeconds(windowSeconds);
        setActive(active);
    }

    // ---- polymorphic behaviour ---------------------------------------------

    /** Short type label shown in the console, e.g. "Sequence". */
    public abstract String getRuleType();

    /** Creates fresh incremental state for one log source. */
    public abstract State newState();

    /** Builds the PatternDescription text from the subtype's parameters. */
    protected abstract String buildPattern();

    /** Parses PatternDescription text (without prefix) into the subtype's parameters. */
    protected abstract void applyPattern(String body);

    /** Prefix used in PatternDescription, e.g. "SEQUENCE". */
    protected abstract String patternPrefix();

    /** The shortest list of event types (in order) that makes this rule fire. Empty for the silence rule. */
    public abstract List<String> matchingEventTypes();

    /** False for rules that are not driven by the event stream (the silence rule). */
    public boolean evaluatesEventStream() {
        return true;
    }

    /**
     * Batch evaluation: replays the events (sorted by time) through a fresh state.
     * Inactive rules never match.
     */
    public final boolean matches(List<SecurityEvent> events) {
        if (!active || !evaluatesEventStream() || events == null || events.isEmpty()) {
            return false;
        }
        List<SecurityEvent> ordered = new ArrayList<>(events);
        ordered.sort(Comparator.comparing(SecurityEvent::getOccurredAt));
        State state = newState();
        for (SecurityEvent e : ordered) {
            if (state.onEvent(e)) {
                return true;
            }
        }
        return false;
    }

    public Duration getWindow() {
        return Duration.ofSeconds(windowSeconds);
    }

    // ---- factory (pure parsing, no database access) ------------------------

    /** Builds the right subtype from a CorrelationRule table row. */
    public static CorrelationRule fromDefinition(int ruleId, String ruleName, String patternDescription,
                                                 int windowSeconds, boolean active) {
        String pattern = Checks.requireText(patternDescription, "PatternDescription", 300);
        String upper = pattern.toUpperCase();
        CorrelationRule rule;
        if (upper.startsWith("SEQUENCE:")) {
            rule = new SequenceRule();
        } else if (upper.startsWith("THRESHOLD:")) {
            rule = new ThresholdRule();
        } else if (upper.startsWith("SILENCE:")) {
            rule = new SilenceRule();
        } else {
            throw new IllegalArgumentException("Unknown rule pattern '" + pattern
                    + "' (expected SEQUENCE:, THRESHOLD: or SILENCE:)");
        }
        rule.setRuleId(ruleId);
        rule.setRuleName(ruleName);
        rule.setWindowSeconds(windowSeconds);
        rule.setActive(active);
        rule.setPatternDescription(pattern);
        return rule;
    }

    // ---- getters / setters -----------------------------------------------

    public int getRuleId() {
        return ruleId;
    }

    public void setRuleId(int ruleId) {
        this.ruleId = Checks.requireNonNegative(ruleId, "RuleID");
    }

    public String getRuleName() {
        return ruleName;
    }

    public void setRuleName(String ruleName) {
        this.ruleName = Checks.requireText(ruleName, "RuleName", 100);
    }

    public String getPatternDescription() {
        return patternDescription;
    }

    /** Re-parses the pattern so the subtype parameters always agree with the stored text. */
    public void setPatternDescription(String patternDescription) {
        String text = Checks.requireText(patternDescription, "PatternDescription", 300);
        String prefix = patternPrefix() + ":";
        if (!text.toUpperCase().startsWith(prefix)) {
            throw new IllegalArgumentException(getRuleType() + " rule pattern must start with '" + prefix + "'");
        }
        applyPattern(text.substring(prefix.length()).trim());
        refreshPattern();
    }

    /** Subclasses call this after changing their parameters. */
    protected final void refreshPattern() {
        this.patternDescription = Checks.requireText(buildPattern(), "PatternDescription", 300);
    }

    public int getWindowSeconds() {
        return windowSeconds;
    }

    public void setWindowSeconds(int windowSeconds) {
        this.windowSeconds = Checks.requirePositive(windowSeconds, "WindowSeconds");
    }

    public boolean isActive() {
        return active;
    }

    public void setActive(boolean active) {
        this.active = active;
    }

    @Override
    public String toString() {
        return getRuleType() + "Rule{id=" + ruleId + ", name='" + ruleName + "', pattern='" + patternDescription
                + "', window=" + windowSeconds + "s, active=" + active + "}";
    }
}
