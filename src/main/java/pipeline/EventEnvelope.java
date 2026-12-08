package pipeline;

import entity.SecurityEvent;

/**
 * An event travelling through the pipeline plus the metadata needed to measure it.
 *
 * @param event           the security event
 * @param clientId        owning client (saves a lookup on the hot path)
 * @param emittedNanos    System.nanoTime() when the producer emitted it - start of the latency clock
 * @param finalAttackStep true for the last event of an injected attack sequence
 */
public record EventEnvelope(SecurityEvent event, int clientId, long emittedNanos, boolean finalAttackStep) {
}
