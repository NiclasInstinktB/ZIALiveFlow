"""Top talker: who talks how much, live from the web and firewall feeds.

Unlike the live flow, no records are buffered here. Every matching line only ends up
as a sum in a row (source, user, location, destination, app) per time bucket. That is
what makes /0 usable: what sits in RAM grows with the number of distinct combinations,
not with the log volume.

    source.py      which lines count (source IP/CIDR/range or location)
    aggregator.py  time buckets, slot limit, queries with drill down
    sessions.py    who is collecting right now: limit, reload grace, idle stop
    workers.py     one process per session and feed (several cores), brakes on overload
    worker.py      the worker process itself
"""
