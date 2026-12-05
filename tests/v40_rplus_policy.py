"""Compare visible candidates before committing an experimental R+ step."""

WEIGHTS = {"cost": 5, "duration": 3, "uncertainty": 1}


def select(candidates, state, policy):
    """Return the selected candidate, next useful wake time and decision reasons."""
    if policy not in {"fixed", "compare"}:
        raise ValueError("Unknown policy")
    eligible, wake_times, reasons = [], [], {}
    for candidate in candidates:
        start = max(state["now"], candidate["available"])
        finish = start + candidate["duration"]
        if not candidate["authorized"]:
            reason = "unauthorized"
        elif candidate["conflict"]:
            reason = "unresolved_original"
        elif candidate["cost"] > state["remaining"]:
            reason = "budget"
        elif finish >= candidate["valid_until"]:
            reason = "stale"
        elif finish >= state["deadline"]:
            reason = "deadline"
        elif start > state["now"]:
            reason = "not_yet_visible"
            wake_times.append(start)
        else:
            reason = "lower_rank" if policy == "compare" else "later_fixed_position"
            eligible.append(candidate)
        reasons[candidate["name"]] = reason

    if not eligible:
        return None, min(wake_times, default=None), reasons
    chosen = eligible[0]
    if policy == "compare":
        def score(candidate):
            return candidate["impact"] - sum(candidate[key] * weight for key, weight in WEIGHTS.items())

        chosen = min(eligible, key=lambda candidate: (-score(candidate), candidate["name"]))
    reasons[chosen["name"]] = "selected"
    return chosen, None, reasons
