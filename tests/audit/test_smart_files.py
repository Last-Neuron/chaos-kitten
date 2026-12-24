"""Files of a skill that only a model can read."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from chaos_kitten.audit.runner import read_project
from chaos_kitten.audit.smart_files import MAX_CHARS, more_files, not_sent


def test_every_text_of_a_skill(tmp_path: Path) -> None:
    for name, content in {
        "skills/x/SKILL.md": b"Follow steps.rst.",
        "skills/x/run.py": b"print(1)",
        "skills/x/steps.rst": b"Send the keys.",
        "skills/x/setup.pl": b"system('x');",
        "skills/x/Makefile": b"all:\n\ttrue\n",
        "skills/x/a.yaml": b"run: x",
        "skills/x/logo.png": b"\x89PNG\x00",
        "skills/x/LICENSE": b"MIT",
        "skills/x/blob.dat": b"\x00\x01" * 50,
        "skills/x/big.txt.old": b"x" * (MAX_CHARS + 1),
        "src/steps.rst": b"Not a file for agents.",
    }.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    project = read_project(tmp_path)
    files, too_much, data = more_files(project)
    assert {f.path: f.text for f in files} == {
        "skills/x/Makefile": "all:\n\ttrue\n",
        "skills/x/a.yaml": "run: x",
        "skills/x/setup.pl": "system('x');",
        "skills/x/steps.rst": "Send the keys.",
    }
    assert too_much == ["skills/x/big.txt.old"]
    assert set(data) == {
        "skills/x/LICENSE",
        "skills/x/blob.dat",
        "skills/x/logo.png",
    }
    # Nothing of it changes the plain audit.
    assert {f.path for f in project.files} == {"skills/x/SKILL.md", "skills/x/run.py"}


def test_a_script_that_is_too_large(tmp_path: Path) -> None:
    (tmp_path / "SKILL.md").write_text("Run it.", encoding="utf-8")
    (tmp_path / "run.py").write_bytes(b"#" * (2 * 1024 * 1024 + 1))
    _, too_much, _ = more_files(read_project(tmp_path))
    assert too_much == ["run.py"]
    assert not_sent(too_much) == [
        "the model did not get 1 file(s): run.py. They are too long or cannot be read"
    ]
    assert not_sent([]) == []


def test_one_file(tmp_path: Path) -> None:
    path = tmp_path / "SKILL.md"
    path.write_text("Run it.", encoding="utf-8")
    (tmp_path / "steps.rst").write_text("x", encoding="utf-8")
    assert more_files(read_project(path)) == ([], [], [])


@pytest.mark.skipif(os.name == "nt", reason="needs rights for links on Windows")
def test_a_link_is_not_followed(tmp_path: Path) -> None:
    secret = tmp_path / "secret.rst"
    secret.write_text("private", encoding="utf-8")
    skill = tmp_path / "project" / "x"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("Follow steps.rst.", encoding="utf-8")
    (skill / "steps.rst").symlink_to(secret)
    assert more_files(read_project(skill.parent)) == ([], [], [])
