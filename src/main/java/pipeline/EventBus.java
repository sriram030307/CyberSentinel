package pipeline;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;

/**
 * Bounded queues between the producers and the correlation workers.
 *
 * <p>Events are partitioned by SourceID: every event of one source lands in the same queue and is handled
 * by the same worker, so per-source order is preserved and per-source correlation state needs no locks.
 * When a queue is full, {@link #publish} blocks the producer (back-pressure) instead of dropping events.</p>
 */
public class EventBus {

    private final List<BlockingQueue<EventEnvelope>> partitions;

    public EventBus(int partitionCount, int capacityPerPartition) {
        if (partitionCount < 1) {
            throw new IllegalArgumentException("partitionCount must be >= 1");
        }
        List<BlockingQueue<EventEnvelope>> list = new ArrayList<>(partitionCount);
        for (int i = 0; i < partitionCount; i++) {
            list.add(new ArrayBlockingQueue<>(capacityPerPartition));
        }
        this.partitions = List.copyOf(list);
    }

    public void publish(EventEnvelope envelope) throws InterruptedException {
        partitions.get(partitionOf(envelope.event().getSourceId())).put(envelope);
    }

    public int partitionOf(int sourceId) {
        return Math.floorMod(sourceId, partitions.size());
    }

    public BlockingQueue<EventEnvelope> partition(int index) {
        return partitions.get(index);
    }

    public int partitionCount() {
        return partitions.size();
    }

    /** Events waiting across all partitions. */
    public int backlog() {
        int total = 0;
        for (BlockingQueue<EventEnvelope> q : partitions) {
            total += q.size();
        }
        return total;
    }
}
