package pipeline;

/** Snapshot of the attack-to-incident latency measurements, in milliseconds. */
public record LatencyStats(long count, double avgMs, double p99Ms, double maxMs, double lastMs) {

    public static final LatencyStats EMPTY = new LatencyStats(0, 0, 0, 0, 0);
}
