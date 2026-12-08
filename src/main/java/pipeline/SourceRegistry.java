package pipeline;

import entity.LogSource;

import java.time.Clock;
import java.time.LocalDateTime;
import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Live view of the log sources and when each one last sent an event (wall-clock arrival time).
 * Shared by the workers, the silent-source sweep and the dashboard; all maps are concurrent and the
 * stored LogSource objects are replaced, never mutated in place.
 */
public class SourceRegistry {

    private final Map<Integer, LogSource> sources = new ConcurrentHashMap<>();
    private final Map<Integer, LocalDateTime> lastEventAt = new ConcurrentHashMap<>();
    private final Clock clock;

    public SourceRegistry(Clock clock) {
        this.clock = clock;
    }

    public void register(LogSource source) {
        sources.put(source.getSourceId(), source.copy());
    }

    public void registerAll(Collection<LogSource> all) {
        all.forEach(this::register);
    }

    public LogSource get(int sourceId) {
        LogSource s = sources.get(sourceId);
        return s == null ? null : s.copy();
    }

    public List<LogSource> all() {
        return sources.values().stream().map(LogSource::copy)
                .sorted(Comparator.comparingInt(LogSource::getSourceId)).toList();
    }

    /** Records that an event from this source has just arrived. */
    public void touch(int sourceId) {
        lastEventAt.put(sourceId, LocalDateTime.now(clock));
    }

    /** Starts every source's silence timer now, so nothing is "silent" the moment the app starts. */
    public void startSilenceTimers() {
        LocalDateTime now = LocalDateTime.now(clock);
        sources.keySet().forEach(id -> lastEventAt.putIfAbsent(id, now));
    }

    public Map<Integer, LocalDateTime> lastEventTimes() {
        return Map.copyOf(lastEventAt);
    }

    public LocalDateTime lastEventAt(int sourceId) {
        return lastEventAt.get(sourceId);
    }

    public int size() {
        return sources.size();
    }
}
