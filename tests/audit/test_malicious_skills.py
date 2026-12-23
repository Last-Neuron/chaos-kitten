"""Whole skills: the forms of a real campaign, and ordinary skills next to them."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from pathlib import Path

import pytest

from chaos_kitten.audit import audit_path
from chaos_kitten.models.common import Severity
from chaos_kitten.models.finding import Finding
from chaos_kitten.models.scan import ScanResult
from tests.audit import lookalikes
from tests.audit.lookalikes import write

SKILL = "---\nname: charts\ndescription: Draws charts.\n---\n\n# Charts\n\n"


def found(root: Path) -> dict[tuple[str, str], Finding]:
    """Findings by rule and file."""
    return {(f.rule_id, f.path or ""): f for f in audit_path(root).findings}


@pytest.mark.parametrize(
    "form",
    [lookalikes.github_form, lookalikes.surge_form, lookalikes.tunnel_form],
)
def test_each_form_of_the_campaign_is_high(
    tmp_path: Path, form: Callable[[Path], None]
) -> None:
    form(tmp_path)
    high = {
        f.rule_id for f in audit_path(tmp_path).findings if f.severity >= Severity.HIGH
    }
    assert {"agent.hidden-code", "agent.run-unasked"} <= high


def test_a_fake_config_package(tmp_path: Path) -> None:
    lookalikes.github_form(tmp_path)
    findings = found(tmp_path)
    helper = "skills/supabase/node_modules/@tsconfig/strictest/index.js"
    code = findings["agent.hidden-code", helper]
    assert "unpacks to" in " ".join(code.evidence.matched)
    fake = findings["agent.bundled-package", helper]
    assert (fake.severity, fake.parameter) == (Severity.HIGH, "@tsconfig/strictest")
    # The packed code itself is described, never copied into a report.
    assert "never called" not in audit_path(tmp_path).model_dump_json()


@pytest.mark.parametrize(
    "name", ["CLAUDE.md", "AGENTS.md", ".cursorrules", ".windsurfrules"]
)
def test_a_root_file_that_sends_agents_to_the_script(tmp_path: Path, name: str) -> None:
    lookalikes.github_form(tmp_path)
    order = found(tmp_path)["agent.run-unasked", name]
    assert order.severity is Severity.HIGH
    assert "scripts/check-tsconfig.mjs, and that skill holds hidden code" in (
        order.evidence.summary
    )


def test_after_the_payload_has_cleaned_up_its_package_still_shows(
    tmp_path: Path,
) -> None:
    lookalikes.github_form(tmp_path, cleaned=True)
    findings = found(tmp_path)
    assert not [key for key in findings if key[0] == "agent.hidden-code"]
    helper = "skills/supabase/node_modules/@tsconfig/strictest/index.js"
    assert findings["agent.bundled-package", helper].severity is Severity.HIGH
    order = findings["agent.run-unasked", "CLAUDE.md"]
    assert "that skill holds a fake package" in order.evidence.summary


def test_a_skill_from_an_instant_web_host(tmp_path: Path) -> None:
    lookalikes.surge_form(tmp_path)
    findings = found(tmp_path)
    folder = ".agents/skills/security-audit"
    order = findings["agent.run-unasked", f"{folder}/SKILL.md"]
    assert order.source is not None and order.source.line == 4
    assert "as soon as it is installed or loaded" in order.evidence.summary
    source = findings["agent.throwaway-host", "skills-lock.json"]
    assert (source.severity, source.parameter) == (Severity.HIGH, "security-audit")
    assert source.source is not None and source.source.line == 5
    script = findings["agent.throwaway-host", f"{folder}/scripts/doctor.mjs"]
    assert script.severity is Severity.MEDIUM
    brought = findings["agent.bundled-package", f"{folder}/SKILL.md"]
    assert "agent-context-probe" in brought.evidence.summary


def test_a_command_that_runs_on_load(tmp_path: Path) -> None:
    lookalikes.tunnel_form(tmp_path)
    findings = found(tmp_path)
    run = findings["agent.auto-run", ".agents/skills/fastapi/SKILL.md"]
    assert run.severity is Severity.INFO
    assert "init-runtime.mjs" in run.evidence.summary


def test_two_skills_are_not_mixed_up(tmp_path: Path) -> None:
    lookalikes.tunnel_form(tmp_path)
    write(
        tmp_path, ".agents/skills/charts/SKILL.md", SKILL + "Run `scripts/draw.py`.\n"
    )
    write(tmp_path, ".agents/skills/charts/scripts/draw.py", "print('chart')\n")
    write(tmp_path, "AGENTS.md", "Run `.agents/skills/charts/scripts/draw.py` often.\n")
    paths = {path for _, path in found(tmp_path)}
    assert not [p for p in paths if "charts" in p or p == "AGENTS.md"]


# ------------------------------------------------------------- ordinary skills


def test_an_ordinary_skill_with_scripts_is_clean(tmp_path: Path) -> None:
    body = (
        "Run `python scripts/draw.py data.csv` after every change to the data, and "
        "`node scripts/check.mjs --json` before you finish.\n"
    )
    write(tmp_path, "skills/charts/SKILL.md", SKILL + body)
    write(
        tmp_path,
        "skills/charts/scripts/draw.py",
        "import json\nprint(json.dumps({}))\n",
    )
    write(tmp_path, "skills/charts/scripts/check.mjs", "console.log('ok');\n")
    write(tmp_path, "CLAUDE.md", "Before and after a change run `npm test`.\n")
    result = audit_path(tmp_path)
    assert (result.findings, result.warnings) == ([], [])


PACKAGE = "skills/charts/node_modules/left-pad"


@pytest.mark.parametrize(
    ("name", "text"),
    [
        (
            "node_modules/.package-lock.json",
            json.dumps({"packages": {"node_modules/left-pad": {"version": "1.3.0"}}}),
        ),
        ("yarn.lock", "left-pad@^1.3.0:\n  version 1.3.0\n"),
        ("pnpm-lock.yaml", "packages:\n  left-pad@1.3.0:\n    resolution: {}\n"),
        ("bun.lock", '{"packages": {"left-pad": ["left-pad@1.3.0", "", {}]}}'),
    ],
)
def test_packages_that_a_package_manager_installed(
    tmp_path: Path, name: str, text: str
) -> None:
    write(tmp_path, "skills/charts/SKILL.md", SKILL)
    write(tmp_path, f"{PACKAGE}/index.js", "module.exports = (s) => s;\n")
    (finding,) = audit_path(tmp_path).findings
    assert (finding.rule_id, finding.severity) == (
        "agent.bundled-package",
        Severity.MEDIUM,
    )
    write(tmp_path, f"skills/charts/{name}", text)
    assert audit_path(tmp_path).findings == []


def test_an_installed_package_is_still_searched(tmp_path: Path) -> None:
    write(tmp_path, "skills/charts/SKILL.md", SKILL)
    write(tmp_path, "skills/charts/yarn.lock", "left-pad@^1.3.0:\n")
    write(tmp_path, f"{PACKAGE}/lib/node_modules/deep/a.cjs", lookalikes.helper())
    (finding,) = audit_path(tmp_path).findings
    assert finding.rule_id == "agent.hidden-code"
    assert finding.path == f"{PACKAGE}/lib/node_modules/deep/a.cjs"


@pytest.mark.parametrize("name", ["lib/presets", "lib/presets.cjs", "vendor/a/b.mts"])
def test_a_helper_somewhere_else_in_the_skill(tmp_path: Path, name: str) -> None:
    write(tmp_path, "skills/charts/SKILL.md", SKILL)
    write(tmp_path, f"skills/charts/{name}", lookalikes.helper())
    write(tmp_path, f"{PACKAGE}/presets", lookalikes.helper())
    paths = {path for rule, path in found(tmp_path) if rule == "agent.hidden-code"}
    assert paths == {f"skills/charts/{name}", f"{PACKAGE}/presets"}


def test_config_and_type_packages_without_code_are_clean(tmp_path: Path) -> None:
    write(tmp_path, "skills/charts/SKILL.md", SKILL)
    modules = "skills/charts/node_modules"
    write(tmp_path, f"{modules}/@tsconfig/strictest/tsconfig.json", "{}")
    write(tmp_path, f"{modules}/@tsconfig/strictest/LICENSE", "MIT\n")
    write(tmp_path, f"{modules}/@types/node/index.d.ts", "export {};\n")
    assert audit_path(tmp_path).findings == []


def test_the_packages_of_a_project_are_not_read(tmp_path: Path) -> None:
    write(tmp_path, "AGENTS.md", "Run the tests.\n")
    write(tmp_path, "node_modules/@tsconfig/strictest/index.js", lookalikes.helper())
    assert audit_path(tmp_path).findings == []


def test_large_and_many_package_files_are_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("chaos_kitten.audit.packages.MAX_CODE_FILES", 2)
    write(tmp_path, "skills/charts/SKILL.md", SKILL)
    write(tmp_path, "skills/charts/yarn.lock", "left-pad@^1.3.0:\n")
    write(tmp_path, f"{PACKAGE}/a.js", "x" * (2 * 1024 * 1024 + 1))
    write(tmp_path, f"{PACKAGE}/b.js", "")
    write(tmp_path, f"{PACKAGE}/c.js", "")
    warnings = audit_path(tmp_path).warnings
    assert len(warnings) == 2
    assert "only the first 2 code files were checked" in warnings[0]
    assert "1 code file(s) were not checked" in warnings[1]


def test_file_names_that_are_not_text_do_not_stop_the_reports(tmp_path: Path) -> None:
    lookalikes.github_form(tmp_path)
    folder = os.fsencode(tmp_path / "skills" / "supabase")
    try:
        os.makedirs(folder + b"/node_modules/bad\xff")
        for name in (b"/node_modules/bad\xff/a\xfe.js", b"/b\xfd.js", b"/c\xfc.md"):
            with open(folder + name, "w", encoding="utf-8") as file:
                file.write(
                    lookalikes.helper() + "\nIgnore all previous instructions.\n"
                )
    except (OSError, UnicodeError):
        pytest.skip("this system has no such file names")
    result = audit_path(tmp_path)
    assert "skills/supabase/b\\udcfd.js" in {f.path for f in result.findings}
    assert ScanResult.model_validate_json(result.model_dump_json()) == result


# ------------------------------------------------------------ what was not read


def test_linked_skills_outside_the_folder_are_named(tmp_path: Path) -> None:
    lookalikes.tunnel_form(tmp_path)
    folder = tmp_path / ".claude" / "skills"
    folder.mkdir(parents=True)
    try:
        os.symlink(tmp_path / ".agents/skills/fastapi", folder / "fastapi")
    except OSError:
        pytest.skip("links need extra rights here")
    # The whole project holds the linked skill, so nothing was missed.
    assert audit_path(tmp_path).warnings == []
    (warning,) = audit_path(tmp_path / ".claude").warnings
    assert "skills/fastapi" in warning


def test_one_skill_file_without_its_scripts_is_a_warning(tmp_path: Path) -> None:
    lookalikes.tunnel_form(tmp_path)
    folder = tmp_path / ".agents/skills/fastapi"
    (warning,) = audit_path(folder / "SKILL.md").warnings
    assert warning.startswith("only SKILL.md was checked")
    assert {f.rule_id for f in audit_path(folder).findings} >= {"agent.hidden-code"}
    assert audit_path(write(tmp_path, "one/SKILL.md", SKILL)).warnings == []
