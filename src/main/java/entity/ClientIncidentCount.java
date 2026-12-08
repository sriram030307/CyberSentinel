package entity;

/** Immutable value object returned by GetMostAffectedClients(). */
public record ClientIncidentCount(int clientId, String companyName, long openIncidents) {
}
