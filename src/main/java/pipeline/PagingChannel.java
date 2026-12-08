package pipeline;

import entity.Analyst;
import entity.Incident;

/** A way of reaching an on-call analyst (SMS, e-mail, chat ...). Implementations may block. */
public interface PagingChannel {

    String name();

    PageResult send(Analyst analyst, Incident incident);
}
