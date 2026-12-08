package pipeline;

/** One row of the SOC dashboard, computed per client by the concurrent aggregation. */
public record ClientThreatSummary(int clientId, String companyName, long openIncidents,
                                  double eventsPerSecond, long totalEvents) {
}
