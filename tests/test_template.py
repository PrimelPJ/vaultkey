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
