package pipeline;

/**
 * Final result of paging for one incident.
 *
 * @param incidentId     the incident that was paged
 * @param acknowledgedBy analyst who acknowledged, or null if nobody did
 * @param escalated      true if the secondary on-call analyst had to be paged
 */
public record PagingOutcome(int incidentId, Integer acknowledgedBy, boolean escalated) {
}
