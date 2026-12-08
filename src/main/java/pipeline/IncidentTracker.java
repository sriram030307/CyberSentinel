package pipeline;

import entity.Incident;

import java.util.Collection;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** In-memory view of incidents for the live dashboard. Updated from the service's incident listener. */
public class IncidentTracker {

    private final Map<Integer, Incident> incidents = new ConcurrentHashMap<>();

    public void upsert(Incident incident) {
        incidents.put(incident.getIncidentId(), incident.copy());
    }

    public void loadAll(Collection<Incident> all) {
        all.forEach(this::upsert);
    }

    public List<Incident> mostRecent(int n) {
        return incidents.values().stream()
                .sorted(Comparator.comparing(Incident::getRaisedAt).reversed()
                        .thenComparing(Comparator.comparingInt(Incident::getIncidentId).reversed()))
                .limit(n).map(Incident::copy).toList();
    }

    public long openCountForClient(int clientId) {
        return incidents.values().stream().filter(i -> i.getClientId() == clientId && i.isOpen()).count();
    }

    public List<Incident> all() {
        return incidents.values().stream().map(Incident::copy).toList();
    }

    public long openCount() {
        return incidents.values().stream().filter(Incident::isOpen).count();
    }
}
