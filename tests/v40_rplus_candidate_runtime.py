"""Generate proposed evidence steps from a visible gap and source catalog."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import sys

FIELDS = {"name", "lane", "covers", "authoritative", "authorized", "available", "valid_until",
          "cost", "duration", "conflict"}


def build_options(snapshot):
    if set(snapshot) != {"gap", "sources"} or not isinstance(snapshot["gap"], str) or not snapshot["gap"]:
        raise ValueError("Expected a visible gap and source catalog")
    sources = snapshot["sources"]
    if not isinstance(sources, list) or len(sources) > 128:
        raise ValueError("Invalid source catalog")
    names, options = set(), []
    for source in sources:
        if not isinstance(source, dict) or set(source) != FIELDS:
            raise ValueError("Invalid source descriptor")
        name = source["name"]
        if not isinstance(name, str) or not name or name in names or source["lane"] not in {"Inventory", "Model", "Review"}:
            raise ValueError("Invalid source identity or lane")
        if not isinstance(source["covers"], list) or not all(isinstance(item, str) for item in source["covers"]):
            raise ValueError("Invalid source coverage")
        for key in ("authoritative", "authorized", "conflict"):
            if type(source[key]) is not bool:
                raise ValueError(f"Invalid {key}")
        for key in ("available", "valid_until", "cost", "duration"):
            if type(source[key]) is not int or source[key] < (0 if key == "available" else 1):
                raise ValueError(f"Invalid {key}")
        names.add(name)
        relevant = snapshot["gap"] in source["covers"]
        option = {key: value for key, value in source.items() if key not in ("covers", "authoritative")}
        option["impact"] = 20 + 60 * relevant + 10 * source["authoritative"]
        option["uncertainty"] = 5 if source["authoritative"] else 18
        options.append(option)
    return options


async def generate(snapshots):
    from openjiuwen.core.session.workflow import create_workflow_session
    from openjiuwen.core.workflow import End, Start, Workflow, WorkflowCard, WorkflowComponent

    class Propose(WorkflowComponent):
        async def invoke(self, inputs, session, context):
            return {"candidates": [build_options(snapshot) for snapshot in snapshots]}

    flow = Workflow(card=WorkflowCard(id="rplus-candidates", name="R+ candidate generation", version="1"))
    flow.set_start_comp("start", Start())
    flow.add_workflow_comp("propose", Propose())
    flow.set_end_comp("end", End(), inputs_schema={"candidates": "${propose.candidates}"})
    flow.add_connection("start", "propose")
    flow.add_connection("propose", "end")
    result = await flow.invoke({}, create_workflow_session(session_id="rplus-candidates"))
    if result.state.value != "COMPLETED":
        raise RuntimeError("Candidate workflow did not complete")
    return result.result["output"]["candidates"]


def main():
    sys.path[:0] = [str(Path(os.environ["RISK_S1_FIXTURE"]).parent), os.environ["RISK_S1_PACKAGES"]]
    from risk_fixture import pipe_loop

    def reject_network(event, _):
        if event in ("socket.connect", "socket.bind", "socket.getaddrinfo"):
            raise PermissionError("Candidate fixture is offline")

    sys.addaudithook(reject_network)
    snapshots = json.load(sys.stdin)
    if not isinstance(snapshots, list) or len(snapshots) > 128:
        raise ValueError("Invalid snapshot batch")
    with ThreadPoolExecutor(max_workers=1) as worker:
        result = worker.submit(lambda: asyncio.run(generate(snapshots), loop_factory=pipe_loop)).result()
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
