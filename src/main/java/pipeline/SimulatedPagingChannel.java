package pipeline;

import entity.Analyst;
import entity.Incident;

import java.time.Duration;
import java.util.random.RandomGenerator;

/** Console simulation of a paging channel: waits a fixed delivery latency, then acks with a probability. */
public class SimulatedPagingChannel implements PagingChannel {

    private final String name;
    private final Duration latency;
    private final double ackProbability;
    private final RandomGenerator random;

    public SimulatedPagingChannel(String name, Duration latency, double ackProbability, RandomGenerator random) {
        this.name = name;
        this.latency = latency;
        this.ackProbability = ackProbability;
        this.random = random;
    }

    @Override
    public String name() {
        return name;
    }

    @Override
    public PageResult send(Analyst analyst, Incident incident) {
        try {
            Thread.sleep(latency);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new PageResult(name, analyst.getAnalystId(), false);
        }
        boolean ack;
        synchronized (random) {
            ack = random.nextDouble() < ackProbability;
        }
        return new PageResult(name, analyst.getAnalystId(), ack);
    }
}
