"""Behaviour tests for the Lambda handler: event parsing and status codes."""

import json
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from src.rotator import handler
from src.rotator.rotation_engine import RotationResult

ARN = "arn:aws:secretsmanager:us-east-1:123456789012:secret:db-AbCdEf"
CONTEXT = SimpleNamespace(aws_request_id="req-1")


def test_resolve_direct_invocation():
    assert handler._resolve_secret_arn({"secret_arn": ARN}) == ARN


def test_resolve_eventbridge_detail():
    assert handler._resolve_secret_arn({"detail": {"secret_arn": ARN}}) == ARN


def test_resolve_sns_envelope():
    event = {
        "Records": [
            {"EventSource": "aws:sns", "Sns": {"Message": json.dumps({"secret_arn": ARN})}}
        ]
    }
    assert handler._resolve_secret_arn(event) == ARN


@pytest.mark.parametrize(
    "event",
    [
        {},
        {"detail": {}},
        {"Records": []},
        # Not from SNS: must not be trusted as a source of the ARN.
        {"Records": [{"EventSource": "aws:sqs", "Sns": {"Message": json.dumps({"secret_arn": ARN})}}]},
        # SNS message that is not JSON.
        {"Records": [{"EventSource": "aws:sns", "Sns": {"Message": "not json"}}]},
    ],
)
def test_resolve_returns_none_for_unusable_events(event):
    assert handler._resolve_secret_arn(event) is None


@pytest.fixture
def fakes(monkeypatch):
    engine = MagicMock()
    audit = MagicMock()
    engine_cls = MagicMock(return_value=engine)
    monkeypatch.setattr(handler, "RotationEngine", engine_cls)
    monkeypatch.setattr(handler, "AuditLogger", MagicMock(return_value=audit))
    monkeypatch.delenv("ROTATION_STRATEGY", raising=False)
    return engine_cls, engine, audit


def test_missing_arn_returns_400_and_does_not_rotate(fakes):
    engine_cls, engine, audit = fakes
    resp = handler.lambda_handler({}, CONTEXT)
    assert resp["statusCode"] == 400
    engine.rotate.assert_not_called()
    audit.record.assert_not_called()


def test_success_returns_200_and_audits(fakes):
    engine_cls, engine, audit = fakes
    engine.rotate.return_value = RotationResult(success=True, message="ok")
    resp = handler.lambda_handler({"secret_arn": ARN}, CONTEXT)
    assert resp["statusCode"] == 200
    assert json.loads(resp["body"]) == {"message": "ok"}
    engine.rotate.assert_called_once_with(ARN)
    audit.record.assert_called_once_with(
        secret_arn=ARN, strategy="api_key", success=True, message="ok"
    )


def test_failure_returns_500_and_audits_the_failure(fakes):
    engine_cls, engine, audit = fakes
    engine.rotate.return_value = RotationResult(success=False, message="boom")
    resp = handler.lambda_handler({"secret_arn": ARN}, CONTEXT)
    assert resp["statusCode"] == 500
    assert audit.record.call_args.kwargs["success"] is False


def test_event_strategy_overrides_environment(fakes, monkeypatch):
    engine_cls, engine, _ = fakes
    engine.rotate.return_value = RotationResult(success=True, message="ok")
    monkeypatch.setenv("ROTATION_STRATEGY", "rds_master")
    handler.lambda_handler({"secret_arn": ARN, "strategy": "rds_user"}, CONTEXT)
    engine_cls.assert_called_once_with(strategy="rds_user")


def test_environment_strategy_used_when_event_has_none(fakes, monkeypatch):
    engine_cls, engine, _ = fakes
    engine.rotate.return_value = RotationResult(success=True, message="ok")
    monkeypatch.setenv("ROTATION_STRATEGY", "rds_master")
    handler.lambda_handler({"secret_arn": ARN}, CONTEXT)
    engine_cls.assert_called_once_with(strategy="rds_master")


def test_unknown_strategy_returns_400_and_does_not_rotate(fakes):
    engine_cls, engine, audit = fakes
    engine_cls.side_effect = ValueError("Unknown strategy 'bogus'.")
    resp = handler.lambda_handler({"secret_arn": ARN, "strategy": "bogus"}, CONTEXT)
    assert resp["statusCode"] == 400
    assert "Unknown strategy" in json.loads(resp["body"])["message"]
    engine.rotate.assert_not_called()
    audit.record.assert_not_called()
