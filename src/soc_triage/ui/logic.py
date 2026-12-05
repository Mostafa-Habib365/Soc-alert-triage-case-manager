REQUIRED = ("alert_id", "timestamp", "source", "event_type")


def priority(score):
    return "P1" if score >= 80 else "P2" if score >= 60 else "P3" if score >= 40 else "P4"


def is_valid(a):
    port = a.get("dst_port")
    return all(a.get(k) for k in REQUIRED) and (port is None or (isinstance(port, int) and 0 <= port <= 65535))
