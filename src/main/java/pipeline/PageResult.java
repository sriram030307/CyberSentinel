package pipeline;

/** Result of paging one analyst through one channel. */
public record PageResult(String channel, int analystId, boolean acknowledged) {
}
