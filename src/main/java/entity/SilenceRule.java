package entity;

import java.util.List;

/**
 * The "log source went silent" rule. It is not driven by events: the scheduled silent-source sweep
 * raises its incidents when a source sends nothing for WindowSeconds.
 * Pattern text: {@code SILENCE: no events received from a log source within the window}
 */
public class SilenceRule extends CorrelationRule {

    private String note = "no events received from a log source within the window";

    public SilenceRule() {
    }

    public SilenceRule(int ruleId, String ruleName, int windowSeconds, boolean active) {
        super(ruleId, ruleName, windowSeconds, active);
        refreshPattern();
    }

    @Override
    public String getRuleType() {
        return "Silence";
    }

    @Override
    protected String patternPrefix() {
        return "SILENCE";
    }

    @Override
    protected String buildPattern() {
        return "SILENCE: " + note;
    }

    @Override
    protected void applyPattern(String body) {
        this.note = body.isBlank() ? note : body;
    }

    @Override
    public List<String> matchingEventTypes() {
        return List.of();
    }

    @Override
    public boolean evaluatesEventStream() {
        return false;
    }

    @Override
    public State newState() {
        return event -> false;
    }
}
