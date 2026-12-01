"""Regression test: every module must import cleanly (issue: broken notifier import)."""

import importlib

import pytest

MODULES = [
    "src.rotator.notifier",
    "src.rotator.rotation_engine",
    "src.rotator.handler",
    "src.utils.audit",
]


@pytest.mark.parametrize("name", MODULES)
def test_module_imports(name):
    assert importlib.import_module(name) is not None
