package pipeline;

import java.util.Arrays;

/**
 * Records "final attack event emitted -> incident raised" latencies. Keeps exact count / max / average
 * and the most recent 10,000 samples for the p99. Thread-safe.
 */
public class LatencyRecorder {

    private static final int RESERVOIR = 10_000;

    private final long[] samples = new long[RESERVOIR];
    private long count;
    private long sumNanos;
    private long maxNanos;
    private long lastNanos;

    public synchronized void record(long nanos) {
        samples[(int) (count % RESERVOIR)] = nanos;
        count++;
        sumNanos += nanos;
        maxNanos = Math.max(maxNanos, nanos);
        lastNanos = nanos;
    }

    public synchronized LatencyStats snapshot() {
        if (count == 0) {
            return LatencyStats.EMPTY;
        }
        int n = (int) Math.min(count, RESERVOIR);
        long[] copy = Arrays.copyOf(samples, n);
        Arrays.sort(copy);
        long p99 = copy[Math.min(n - 1, (int) Math.ceil(n * 0.99) - 1)];
        return new LatencyStats(count, ms(sumNanos / (double) count), ms(p99), ms(maxNanos), ms(lastNanos));
    }

    private static double ms(double nanos) {
        return nanos / 1_000_000.0;
    }
}
