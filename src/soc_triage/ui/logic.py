def priority(score):
    if score >= 80: return "P1"
    if score >= 60: return "P2"
    if score >= 40: return "P3"
    return "P4"


def is_valid(a):
    s = a.get("severity_score")
    return (
        bool(a.get("source_host"))
        and bool(a.get("username"))
        and isinstance(s, int)
        and not isinstance(s, bool)
        and 0 <= s <= 100
    )
