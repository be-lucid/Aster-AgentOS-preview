"""Run candidate selection on a managed risk coordinator's visible snapshot."""

import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from v40_rplus_policy import select


def decide(snapshot):
    pending = any(step["evidence"] is None for item in snapshot["originalSteps"].values()
                  for step in item["steps"].values())
    candidates = [dict(candidate, conflict=candidate["conflict"] or pending)
                  for candidate in snapshot["candidates"]]
    chosen, wake, reasons = select(candidates, snapshot["state"], snapshot["policy"])
    return {"candidate": chosen, "waitUntil": wake, "reasons": reasons,
            "originalPending": pending}


if __name__ == "__main__":
    print(json.dumps(decide(json.load(sys.stdin)), sort_keys=True))
