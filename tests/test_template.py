"""The SAM template must point at code that actually imports and sets valid env vars."""

import importlib
import re
from pathlib import Path

TEMPLATE = Path(__file__).resolve().parents[1] / "infra" / "template.yaml"
RESERVED = {"AWS_REGION", "AWS_DEFAULT_REGION", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"}


def _text() -> str:
    return TEMPLATE.read_text()


def test_code_uri_is_the_repo_root_relative_to_the_template():
    code_uri = re.search(r"^\s*CodeUri:\s*(\S+)", _text(), re.M).group(1)
    resolved = (TEMPLATE.parent / code_uri).resolve()
    assert (resolved / "src" / "rotator" / "handler.py").is_file()


def test_handler_module_imports_from_code_uri_root():
    handler = re.search(r"^\s*Handler:\s*(\S+)", _text(), re.M).group(1)
    module, _, func = handler.rpartition(".")
    assert hasattr(importlib.import_module(module), func)


def test_no_reserved_lambda_environment_variables():
    names = set(re.findall(r"^\s+([A-Z][A-Z0-9_]+):\s", _text(), re.M))
    assert not names & RESERVED


def test_policy_allows_every_secrets_manager_call_the_engine_makes():
    engine = (TEMPLATE.parents[1] / "src" / "rotator" / "rotation_engine.py").read_text()
    calls = set(re.findall(r"self\.sm\.(\w+)\(", engine))
    needed = {"secretsmanager:" + "".join(p.title() for p in c.split("_")) for c in calls}
    allowed = set(re.findall(r"^\s*-\s*(secretsmanager:\w+)\s*$", _text(), re.M))
    assert needed, "expected the engine to call Secrets Manager"
    assert needed <= allowed, f"missing in template policy: {sorted(needed - allowed)}"


def test_schedule_sends_a_secret_arn_to_the_handler():
    # EventBridge's own scheduled event has no secret_arn, so the handler would
    # answer 400 on every run unless the schedule carries one as its Input.
    text = _text()
    event = text.split("ScheduledRotation:", 1)[1].split("\n\n", 1)[0]
    match = re.search(r"^\s*Input:\s*(.+)$", event, re.M)
    assert match, "the schedule event has no Input"
    assert "secret_arn" in match.group(1)
