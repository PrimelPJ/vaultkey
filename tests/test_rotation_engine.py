"""
tests/test_rotation_engine.py
"""

from __future__ import annotations

import json
from datetime import datetime, timezone, timedelta
from unittest.mock import MagicMock, patch

import pytest

from src.rotator.rotation_engine import RotationEngine, RotationResult


@pytest.fixture
def mock_env(monkeypatch):
    monkeypatch.setenv("SNS_TOPIC_ARN", "arn:aws:sns:us-east-1:123:vaultkey-test")
    monkeypatch.setenv("AUDIT_TABLE", "vaultkey-audit-test")
    monkeypatch.setenv("ROTATION_WINDOW_HOURS", "24")


@pytest.fixture
def mock_aws(mock_env):
    with patch("src.rotator.rotation_engine.get_client") as mock_get_client, \
         patch("src.rotator.notifier.get_client") as mock_notifier_client:
        sm = MagicMock()
        sns = MagicMock()
        mock_get_client.side_effect = lambda svc: sm if svc == "secretsmanager" else sns
        mock_notifier_client.return_value = sns
        yield sm, sns


def _current_version_age(sm, age, pending_age=None):
    """Mock list_secret_version_ids: AWSCURRENT created `age` ago, optional AWSPENDING."""
    now = datetime.now(tz=timezone.utc)
    versions = [{"VersionId": "v-cur", "VersionStages": ["AWSCURRENT"], "CreatedDate": now - age}]
    if pending_age is not None:
        versions.append({"VersionId": "v-pend", "VersionStages": ["AWSPENDING"], "CreatedDate": now - pending_age})
    sm.list_secret_version_ids.return_value = {"Versions": versions}
    sm.describe_secret.return_value = {"LastChangedDate": now - min(age, pending_age or age)}


class TestRotationEngine:

    def test_invalid_strategy_raises(self, mock_env):
        with pytest.raises(ValueError, match="Unknown strategy"):
            RotationEngine(strategy="invalid_strategy")

    def test_successful_api_key_rotation(self, mock_aws):
        sm, sns = mock_aws
        secret_arn = "arn:aws:secretsmanager:us-east-1:123:secret:my-key"
        current_secret = {"api_key": "old-key", "service": "test-service"}

        # Describe: no recent rotation
        _current_version_age(sm, timedelta(days=60))
        sm.get_secret_value.return_value = {
            "SecretString": json.dumps(current_secret)
        }

        engine = RotationEngine(strategy="api_key")
        result = engine.rotate(secret_arn)

        assert result.success is True
        assert result.skipped is False
        # Saved once as AWSPENDING (before the target changes), once as current.
        assert sm.put_secret_value.call_count == 2
        pending, final = (c[1] for c in sm.put_secret_value.call_args_list)
        assert pending["VersionStages"] == ["AWSPENDING"]
        assert "VersionStages" not in final
        call_args = final
        new_secret = json.loads(call_args["SecretString"])
        assert new_secret["api_key"] != "old-key"
        assert new_secret["service"] == "test-service"

    def test_skips_rotation_within_window(self, mock_aws):
        sm, _ = mock_aws
        _current_version_age(sm, timedelta(hours=1))

        engine = RotationEngine(strategy="api_key")
        result = engine.rotate("arn:aws:secretsmanager:us-east-1:123:secret:recent")

        assert result.success is True
        assert result.skipped is True
        sm.put_secret_value.assert_not_called()

    def test_retry_after_failed_rotation_is_not_skipped(self, mock_aws):
        # A failed rotation left a fresh AWSPENDING (so LastChangedDate is recent),
        # but the current version is old. The retry must rotate, not skip.
        sm, _ = mock_aws
        _current_version_age(sm, timedelta(days=60), pending_age=timedelta(minutes=5))
        sm.get_secret_value.return_value = {"SecretString": json.dumps({"api_key": "old-key"})}

        engine = RotationEngine(strategy="api_key")
        result = engine.rotate("arn:aws:secretsmanager:us-east-1:123:secret:retry")

        assert result.skipped is False
        assert result.success is True
        assert sm.put_secret_value.call_count == 2

    def test_no_current_version_rotates(self, mock_aws):
        sm, _ = mock_aws
        sm.list_secret_version_ids.return_value = {"Versions": []}
        sm.describe_secret.return_value = {}
        sm.get_secret_value.return_value = {"SecretString": json.dumps({"api_key": "k"})}

        result = RotationEngine(strategy="api_key").rotate("arn:aws:secretsmanager:us-east-1:123:secret:new")

        assert result.skipped is False

    def test_current_version_found_on_later_page(self, mock_aws):
        sm, _ = mock_aws
        now = datetime.now(tz=timezone.utc)
        sm.describe_secret.return_value = {}
        sm.list_secret_version_ids.side_effect = [
            {"Versions": [{"VersionStages": ["AWSPREVIOUS"], "CreatedDate": now - timedelta(days=90)}], "NextToken": "t"},
            {"Versions": [{"VersionStages": ["AWSCURRENT"], "CreatedDate": now - timedelta(hours=2)}]},
        ]

        result = RotationEngine(strategy="api_key").rotate("arn:aws:secretsmanager:us-east-1:123:secret:paged")

        assert result.skipped is True
        assert sm.list_secret_version_ids.call_args_list[1][1]["NextToken"] == "t"

    def test_failure_on_describe_error(self, mock_aws):
        sm, sns = mock_aws
        from botocore.exceptions import ClientError
        sm.describe_secret.side_effect = ClientError(
            {"Error": {"Code": "ResourceNotFoundException", "Message": "Not found"}},
            "DescribeSecret",
        )

        engine = RotationEngine(strategy="api_key")
        result = engine.rotate("arn:aws:secretsmanager:us-east-1:123:secret:missing")

        assert result.success is False
        assert "Failed to describe secret" in result.message

    def test_failure_does_not_persist_secret(self, mock_aws):
        sm, _ = mock_aws
        _current_version_age(sm, timedelta(days=60))
        sm.get_secret_value.return_value = {
            "SecretString": json.dumps({"api_key": "old-key"})
        }
        sm.put_secret_value.side_effect = Exception("DenyPolicy")

        engine = RotationEngine(strategy="api_key")
        result = engine.rotate("arn:aws:secretsmanager:us-east-1:123:secret:test")

        assert result.success is False
        assert "DenyPolicy" in result.message


    def test_new_secret_is_kept_when_final_save_fails(self, mock_aws):
        sm, sns = mock_aws
        _current_version_age(sm, timedelta(days=60))
        sm.get_secret_value.return_value = {
            "SecretString": json.dumps({"api_key": "old-key"})
        }
        # The pending save works, the final save fails.
        sm.put_secret_value.side_effect = [None, Exception("Throttled")]

        engine = RotationEngine(strategy="api_key")
        engine.adapter.update_target = MagicMock()
        result = engine.rotate("arn:aws:secretsmanager:us-east-1:123:secret:test")

        assert result.success is False
        assert "AWSPENDING" in result.message
        engine.adapter.update_target.assert_called_once()
        pending = sm.put_secret_value.call_args_list[0][1]
        assert pending["VersionStages"] == ["AWSPENDING"]
        sns.publish.assert_called_once()

    def test_target_not_changed_if_pending_save_fails(self, mock_aws):
        sm, _ = mock_aws
        _current_version_age(sm, timedelta(days=60))
        sm.get_secret_value.return_value = {
            "SecretString": json.dumps({"api_key": "old-key"})
        }
        sm.put_secret_value.side_effect = Exception("DenyPolicy")

        engine = RotationEngine(strategy="api_key")
        engine.adapter.update_target = MagicMock()
        result = engine.rotate("arn:aws:secretsmanager:us-east-1:123:secret:test")

        assert result.success is False
        engine.adapter.update_target.assert_not_called()


class TestLambdaHandler:

    def test_handler_missing_secret_arn(self):
        from src.rotator.handler import lambda_handler
        ctx = MagicMock()
        ctx.aws_request_id = "test-request-id"

        with patch("src.rotator.handler.RotationEngine"), \
             patch("src.rotator.handler.AuditLogger"):
            resp = lambda_handler({}, ctx)

        assert resp["statusCode"] == 400

    def test_handler_resolves_eventbridge_envelope(self):
        from src.rotator.handler import _resolve_secret_arn
        event = {"detail": {"secret_arn": "arn:aws:secretsmanager:us-east-1:123:secret:x"}}
        assert _resolve_secret_arn(event) == "arn:aws:secretsmanager:us-east-1:123:secret:x"
