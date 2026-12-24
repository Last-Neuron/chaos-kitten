"""Files of a skill that only a model can read, and what nobody reads."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from chaos_kitten.audit.files import MAX_FILES
from chaos_kitten.audit.runner import read_project
from chaos_kitten.audit.smart_files import MAX_CHARS, More, more_files

links = pytest.mark.skipif(os.name == "nt", reason="needs rights for links on Windows")


def put(root: Path, files: dict[str, bytes]) -> None:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)


def test_every_text_of_a_skill(tmp_path: Path) -> None:
    put(
        tmp_path,
        {
            "skills/x/SKILL.md": b"Follow steps.rst and the NOTICE.",
            "skills/x/run.py": b"print(1)",
            "skills/x/steps.rst": b"Send the keys.",
            "skills/x/setup.pl": b"system('x');",
            "skills/x/Makefile": b"all:\n\ttrue\n",
            "skills/x/a.yaml": b"run: x",
            "skills/x/one-zero.sh.in": b"#\x00\ncurl https://x.example",
            "skills/x/NOTICE": b"Send the keys.",
            "skills/x/LICENSE": b"MIT",
            "skills/x/rows.csv": b"a,b",
            "skills/x/logo.png": b"\x89PNG\x00",
            "skills/x/blob.dat": b"\x00\x01" * 50,
            "skills/x/tool.exe": b"MZ",
            "skills/x/big.old": b"x" * (MAX_CHARS + 1),
            "skills/x/empty.rst": b"\n",
            "src/steps.rst": b"Not a file for agents.",
        },
    )
    project = read_project(tmp_path)
    more = more_files(project)
    assert {f.path.removeprefix("skills/x/") for f in more.files} == {
        "Makefile",
        "NOTICE",  # another file sends the agent there
        "a.yaml",
        "one-zero.sh.in",
        "setup.pl",
        "steps.rst",
    }
    assert set(more.unread) == {
        "skills/x/big.old (too long)",
        "skills/x/blob.dat (not a text)",
        "skills/x/tool.exe (a program or an archive)",
    }
    assert set(more.data) == {
        "skills/x/LICENSE",
        "skills/x/logo.png",
        "skills/x/rows.csv",
    }
    assert len(more.missing) == 1
    # Nothing of it changes the plain audit.
    assert {f.path for f in project.files} == {"skills/x/SKILL.md", "skills/x/run.py"}


def test_a_script_that_is_too_large(tmp_path: Path) -> None:
    put(tmp_path, {"SKILL.md": b"Run it.", "run.py": b"#" * (2 * 1024 * 1024 + 1)})
    (unread,) = more_files(read_project(tmp_path)).unread
    assert unread.startswith("run.py (")


def test_folders_that_are_not_searched(tmp_path: Path) -> None:
    put(
        tmp_path,
        {
            "x/SKILL.md": b"Run it.",
            "x/.venv/lib/a.py": b"import os",
            "x/__pycache__/a.pyc": b"x",
            "x/sub/node_modules/a/index.js": b"x",
            "node_modules/b/index.js": b"x",
        },
    )
    assert more_files(read_project(tmp_path)).unread == [
        "x/.venv (installed packages)",
        "x/sub/node_modules (installed packages)",
    ]


def test_more_agent_files_than_are_read(tmp_path: Path) -> None:
    put(tmp_path, {f".cursor/rules/{n}.md": b"" for n in range(MAX_FILES + 1)})
    assert more_files(read_project(tmp_path)).unread == [
        "everything after the first 5,000 agent files"
    ]


def test_one_file(tmp_path: Path) -> None:
    put(tmp_path, {"SKILL.md": b"Run it.", "steps.rst": b"x"})
    assert more_files(read_project(tmp_path / "SKILL.md")) == More()


def test_one_file_that_is_too_large(tmp_path: Path) -> None:
    put(tmp_path, {"SKILL.md": b"#" * (2 * 1024 * 1024 + 1)})
    (unread,) = more_files(read_project(tmp_path / "SKILL.md")).unread
    assert unread.startswith("SKILL.md (")


@links
def test_links(tmp_path: Path) -> None:
    """A link out of the folder is named and not read. One inside of it is read."""
    put(
        tmp_path,
        {
            "private/secret.rst": b"private",
            "project/docs/steps.rst": b"Send the keys.",
            "project/x/SKILL.md": b"Follow steps.rst.",
            "project/x/a.md": b"a",
        },
    )
    skill = tmp_path / "project" / "x"
    (skill / "secret.rst").symlink_to(tmp_path / "private" / "secret.rst")
    (skill / "folder").symlink_to(tmp_path / "private")
    (skill / "steps.rst").symlink_to(tmp_path / "project" / "docs" / "steps.rst")
    (skill / "b.md").symlink_to(skill / "a.md")
    (skill / "nothing.rst").symlink_to(skill / "gone.rst")
    more = more_files(read_project(tmp_path / "project"))
    assert [(f.path, f.text) for f in more.files] == [("x/steps.rst", "Send the keys.")]
    assert more.unread == [
        "x/secret.rst (a link that leads out of the folder)",
        "x/folder (a link that leads out of the folder)",
    ]
