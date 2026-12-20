"""``chaos-kitten init``: the generated file loads with ``load_config``; overwrite rules; prompts."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

import pytest
import yaml
from typer.testing import Result

from chaos_kitten.cli import runner as runner_module
from chaos_kitten.cli.commands import init as init_module
from chaos_kitten.cli.init_template import (
    COMMENTS,
    EXAMPLES,
    PLACEHOLDER_TARGET,
    InitAnswers,
    render_config,
    yaml_value,
)
from chaos_kitten.config import load_config
from chaos_kitten.config.schema import ChaosKittenConfig

Cli = Callable[..., Result]


@pytest.fixture()
def tty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(runner_module, "stdin_is_interactive", lambda: True)
    monkeypatch.setattr(init_module, "stdin_is_interactive", lambda: True)


def test_yes_writes_a_valid_config(cli: Cli, monkeypatch: pytest.MonkeyPatch) -> None:
    Path("openapi.yaml").write_text("openapi: 3.0.3\n", encoding="utf-8")
    result = cli(
        "init",
        "--yes",
        "--target",
        "https://staging.example.com",
        "--spec",
        "./openapi.yaml",
        "--token-env",
        "CK_API_TOKEN",
        "--intensity",
        "low",
        "-f",
        "sarif,html",
    )
    assert result.exit_code == 0, result.stderr
    text = Path("chaos-kitten.yaml").read_text(encoding="utf-8")
    assert text.startswith("# yaml-language-server: $schema=")
    assert "CK_API_TOKEN" in text and "export CK_API_TOKEN" in result.stdout
    monkeypatch.setenv("CK_API_TOKEN", "t0k3n-placeholder")
    config = load_config("chaos-kitten.yaml")
    assert config.target.base_url == "https://staging.example.com"
    assert config.target.spec == "./openapi.yaml"
    assert config.scan.intensity == "low"
    assert config.reporting.formats == ["sarif", "html"]
    token = config.auth.identities["default"].token
    assert token is not None and token.get_secret_value() == "t0k3n-placeholder"


def test_yes_without_target_uses_placeholder(
    cli: Cli, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert cli("init", "--yes").exit_code == 0
    text = Path("chaos-kitten.yaml").read_text(encoding="utf-8")
    assert PLACEHOLDER_TARGET in text
    assert load_config("chaos-kitten.yaml").target.base_url == "http://localhost:8080"
    monkeypatch.setenv("API_BASE_URL", "https://from-env.example.com")
    assert (
        load_config("chaos-kitten.yaml").target.base_url
        == "https://from-env.example.com"
    )


def test_generated_file_has_every_key_documented() -> None:
    text = render_config(InitAnswers())
    data = yaml.safe_load(text)
    defaults = ChaosKittenConfig.model_validate({"target": {"base_url": "http://x"}})
    assert set(data) == set(ChaosKittenConfig.model_fields)
    for section in ("executor", "safety", "scan", "llm", "reporting"):
        model = getattr(defaults, section)
        for name in type(model).model_fields:
            commented = f"# {name}:" in text
            assert name in data[section] or commented, f"{section}.{name} missing"
    # every comment/example key refers to a real field
    for dotted in [*COMMENTS, *EXAMPLES]:
        node: object = ChaosKittenConfig
        for part in dotted.split("."):
            fields = getattr(node, "model_fields", {})
            assert part in fields, dotted
            node = fields[part].annotation


def test_refuses_to_overwrite(cli: Cli) -> None:
    Path("chaos-kitten.yaml").write_text("keep me\n", encoding="utf-8")
    result = cli("init", "--yes")
    assert result.exit_code == 2
    assert "--force" in result.stderr
    assert Path("chaos-kitten.yaml").read_text(encoding="utf-8") == "keep me\n"
    assert cli("init", "--yes", "--force").exit_code == 0
    assert "keep me" not in Path("chaos-kitten.yaml").read_text(encoding="utf-8")


def test_custom_path(cli: Cli) -> None:
    result = cli(
        "init", "--yes", "-c", "configs/ci.yaml", "-t", "http://127.0.0.1:8080"
    )
    assert result.exit_code == 0
    assert Path("configs/ci.yaml").is_file()
    assert f"-c {Path('configs/ci.yaml')}" in result.stdout


def test_invalid_inputs(cli: Cli) -> None:
    assert cli("init", "--yes", "--target", "ftp://nope").exit_code == 2
    assert cli("init", "--yes", "--target", "not a url").exit_code == 2
    assert cli("init", "--yes", "--token-env", "lower-case").exit_code == 2
    assert cli("init", "--yes", "-f", "docx").exit_code == 2
    assert not Path("chaos-kitten.yaml").exists()


def test_without_terminal_requires_yes(cli: Cli) -> None:
    result = cli("init")
    assert result.exit_code == 2
    assert "--yes" in result.stderr


def test_interactive_prompts(
    cli: Cli, tty: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    answers = "\n".join(
        [
            "not-a-url",  # rejected, asked again
            "https://api.example.com",
            "https://api.example.com/openapi.json",
            "y",
            "MY_TOKEN",
            "OTHER_USER_TOKEN",
            "extreme",  # rejected
            "high",
        ]
    )
    result = cli("init", input=answers + "\n")
    assert result.exit_code == 0, result.stderr
    monkeypatch.setenv("MY_TOKEN", "a")
    monkeypatch.setenv("OTHER_USER_TOKEN", "b")
    config = load_config("chaos-kitten.yaml")
    assert config.target.base_url == "https://api.example.com"
    assert config.target.spec == "https://api.example.com/openapi.json"
    assert set(config.auth.identities) == {"default", "user_b"}
    assert config.scan.intensity == "high"


def test_interactive_no_token(cli: Cli, tty: None) -> None:
    result = cli("init", "-t", "http://127.0.0.1:8080", input="\nn\n\n")
    assert result.exit_code == 0, result.stderr
    config = load_config("chaos-kitten.yaml")
    assert config.auth.identities == {}
    assert config.target.spec is None


def test_yaml_value_quotes_everything_safely() -> None:
    for value in ["a: b", "#comment", "{x}", "yes", "${VAR}", 'q"uote', "multi\nline"]:
        assert yaml.safe_load(f"k: {yaml_value(value)}")["k"] == value
    assert yaml_value(None) == "null"
    assert yaml_value(True) == "true"
    assert yaml_value(3) == "3"


def test_target_with_yaml_specials_round_trips(cli: Cli) -> None:
    url = "http://127.0.0.1:8080/api?x=1#frag"
    assert cli("init", "--yes", "-t", url).exit_code == 0
    assert load_config("chaos-kitten.yaml").target.base_url.startswith(
        "http://127.0.0.1:8080/api"
    )
