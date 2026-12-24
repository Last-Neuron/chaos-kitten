"""A stand-in for the ``claude`` program: a real process that answers like it.

``install`` puts it into a folder the way the real one is installed: a script on Linux and
macOS, and on Windows a ``claude.cmd`` that starts another program.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

SCRIPT = """
import json, os, sys, time
from pathlib import Path

home = Path(__file__).parent
args = sys.argv[1:]
text = sys.stdin.buffer.read().decode("utf-8")
seen = {
    "args": args,
    "stdin": text,
    "cwd": os.getcwd(),
    "files": sorted(os.listdir(".")),
    "env": {k: v for k, v in os.environ.items() if k.startswith(("CLAUDE", "MAX_"))},
    "system": Path(args[args.index("--system-prompt-file") + 1]).read_text("utf-8"),
}
runs = home / "runs.jsonl"
with runs.open("a", encoding="utf-8") as out:
    out.write(json.dumps(seen) + "\\n")
plan = json.loads((home / "plan.json").read_text("utf-8"))
time.sleep(plan.get("sleep", 0))
sys.stderr.write(plan.get("stderr", ""))
sys.stdout.write(plan["stdout"] if "stdout" in plan else json.dumps(plan["answer"]))
sys.exit(plan.get("code", 0))
"""


def install(folder: Path, **plan: Any) -> Path:
    """Put a fake ``claude`` into ``folder``. ``plan`` is what it does when it runs."""
    folder.mkdir(parents=True, exist_ok=True)
    script = folder / "fake_claude_program.py"
    script.write_text(SCRIPT, encoding="utf-8")
    (folder / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
    if os.name == "nt":
        program = folder / "claude.cmd"
        program.write_text(
            f'@"{sys.executable}" -I "%~dp0{script.name}" %*\n', encoding="utf-8"
        )
    else:
        program = folder / "claude"
        program.write_text(
            f'#!/bin/sh\nexec "{sys.executable}" -I "{script}" "$@"\n', encoding="utf-8"
        )
        program.chmod(0o755)
    return program


def runs(folder: Path) -> list[dict[str, Any]]:
    """What the fake saw, one entry for each start."""
    lines = (folder / "runs.jsonl").read_text("utf-8").splitlines()
    return [json.loads(line) for line in lines]


def result(answer: dict[str, Any] | None, **fields: Any) -> dict[str, Any]:
    """The JSON that Claude Code prints for one run."""
    payload: dict[str, Any] = {
        "type": "result",
        "subtype": "success",
        "is_error": False,
        "result": "done",
        "total_cost_usd": 0.05,
        "usage": {
            "input_tokens": 10,
            "cache_creation_input_tokens": 200,
            "cache_read_input_tokens": 3,
            "output_tokens": 40,
        },
        "modelUsage": {
            "claude-haiku-5-5": {"costUSD": 0.001},
            "claude-opus-5-5": {"costUSD": 0.049},
        },
    }
    if answer is not None:
        payload["structured_output"] = answer
    return payload | fields
