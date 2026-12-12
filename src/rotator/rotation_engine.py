"""
vaultkey.rotation_engine
------------------------
Core rotation orchestration. Pulls the current secret, delegates
credential generation and target update to the appropriate adapter,
then writes the new value back to Secrets Manager.

Idempotency: if the AWSCURRENT version was created within
ROTATION_WINDOW_HOURS, the engine skips rotation and returns a no-op
result. LastChangedDate is not used: our own AWSPENDING write bumps it,
so a failed rotation would look like a fresh one and retries would skip.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from typing import Any

import boto3
from botocore.exceptions import ClientError

from .adapters.rds import RDSMasterAdapter, RDSUserAdapter
from .adapters.api_key import APIKeyAdapter
from .notifier import Notifier
from ..utils.aws_clients import get_client

logger = logging.getLogger(__name__)

ADAPTER_REGISTRY: dict[str, type] = {
    "rds_master": RDSMasterAdapter,
    "rds_user":   RDSUserAdapter,
    "api_key":    APIKeyAdapter,
}

DEFAULT_ROTATION_WINDOW_HOURS = 24
DEFAULT_MAX_RETRY_ATTEMPTS = 3
DEFAULT_ROTATION_TIMEOUT_SECONDS = 300


@dataclass
class RotationResult:
    success: bool
    message: str
    skipped: bool = False
    rotated_at: datetime | None = None


class RotationEngine:
    """
    Orchestrates a full rotation cycle for a single secret.

    Usage:
        engine = RotationEngine(strategy="api_key")
        result = engine.rotate("arn:aws:secretsmanager:...")
    """

    def __init__(self, strategy: str = "api_key") -> None:
        if strategy not in ADAPTER_REGISTRY:
            raise ValueError(
                f"Unknown strategy '{strategy}'. "
                f"Valid options: {list(ADAPTER_REGISTRY)}"
            )
        self.strategy = strategy
        self.adapter = ADAPTER_REGISTRY[strategy]()
        self.sm = get_client("secretsmanager")
        self.notifier = Notifier(
            topic_arn=os.environ.get("SNS_TOPIC_ARN", "")
        )
        self.window_hours = int(os.environ.get("ROTATION_WINDOW_HOURS", DEFAULT_ROTATION_WINDOW_HOURS))

    def rotate(self, secret_arn: str) -> RotationResult:
        """Execute a full rotation for the given secret ARN."""
        logger.info("Starting rotation for %s using %s", secret_arn, self.strategy)

        try:
            self._describe_secret(secret_arn)
        except ClientError as exc:
            msg = f"Failed to describe secret: {exc}"
            logger.error(msg)
            self.notifier.notify(secret_arn, success=False, message=msg)
            return RotationResult(success=False, message=msg)

        try:
            last_rotated = self._current_version_created(secret_arn)
        except ClientError as exc:
            msg = f"Failed to list secret versions: {exc}"
            logger.error(msg)
            self.notifier.notify(secret_arn, success=False, message=msg)
            return RotationResult(success=False, message=msg)

        if self._within_rotation_window(last_rotated):
            msg = f"Secret rotated within the last {self.window_hours}h; skipping."
            logger.info(msg)
            return RotationResult(success=True, message=msg, skipped=True)

        try:
            current_secret = self._get_secret_value(secret_arn)
            new_secret = self.adapter.generate_secret(current_secret)
            # Keep the new value in Secrets Manager before the target changes,
            # so it cannot be lost if a later step fails.
            self._put_secret_value(secret_arn, new_secret, stage="AWSPENDING")
            self.adapter.update_target(new_secret)
        except Exception as exc:
            msg = f"Rotation failed: {exc}"
            logger.exception(msg)
            self.notifier.notify(secret_arn, success=False, message=msg)
            return RotationResult(success=False, message=msg)

        try:
            self._put_secret_value(secret_arn, new_secret)
        except Exception as exc:
            msg = (
                f"Rotation failed: the target was updated but saving the new "
                f"value as current failed ({exc}). The new value is stored as "
                f"AWSPENDING on {secret_arn}; promote it to AWSCURRENT."
            )
            logger.exception(msg)
            self.notifier.notify(secret_arn, success=False, message=msg)
            return RotationResult(success=False, message=msg)

        msg = f"Successfully rotated {secret_arn}"
        logger.info(msg)
        self.notifier.notify(secret_arn, success=True, message=msg)
        return RotationResult(success=True, message=msg, rotated_at=datetime.now(tz=timezone.utc))

    def _describe_secret(self, secret_arn: str) -> dict[str, Any]:
        return self.sm.describe_secret(SecretId=secret_arn)

    def _get_secret_value(self, secret_arn: str) -> dict[str, Any]:
        resp = self.sm.get_secret_value(SecretId=secret_arn)
        raw = resp.get("SecretString") or resp.get("SecretBinary", "{}")
        return json.loads(raw)

    def _put_secret_value(
        self, secret_arn: str, value: dict[str, Any], stage: str | None = None
    ) -> None:
        kwargs: dict[str, Any] = {}
        if stage:
            kwargs["VersionStages"] = [stage]
        self.sm.put_secret_value(
            SecretId=secret_arn,
            SecretString=json.dumps(value),
            **kwargs,
        )

    def _current_version_created(self, secret_arn: str) -> datetime | None:
        """CreatedDate of the AWSCURRENT version, i.e. the last rotation that finished."""
        kwargs: dict[str, Any] = {"SecretId": secret_arn}
        while True:
            page = self.sm.list_secret_version_ids(**kwargs)
            for version in page.get("Versions", []):
                if "AWSCURRENT" in version.get("VersionStages", []):
                    return version.get("CreatedDate")
            if not page.get("NextToken"):
                return None
            kwargs["NextToken"] = page["NextToken"]

    def _within_rotation_window(self, last_rotated: datetime | None) -> bool:
        if not last_rotated:
            return False
        cutoff = datetime.now(tz=timezone.utc) - timedelta(hours=self.window_hours)
        return last_rotated > cutoff


# Recommended rotation intervals by secret type (seconds).
# Based on NIST SP 800-57 and SOC 2 Type II audit requirements.
ROTATION_INTERVALS = {
    "database_credential": 86400,      # 24 hours
    "api_key": 604800,                 # 7 days
    "oauth_token": 604800,             # 7 days
    "iam_access_key": 604800,          # 7 days
    "jwt_secret": 2592000,             # 30 days
    "service_account": 2592000,        # 30 days
    "ssh_key": 7776000,                # 90 days
    "tls_certificate": 7776000,        # 90 days
    "encryption_key": 31536000,        # 365 days
    "webhook_key": 2592000,            # 30 days
    "api_gateway": 604800,             # 7 days
    "custom_header": 2592000,          # 30 days
    "saml_token": 86400,               # 24 hours
    "ca_credential": 7776000,          # 90 days
    "oidc_client_secret": 2592000,     # 30 days
    "mfa_totp_seed": 7776000,          # 90 days
}

# Grace period after rotation before the old secret is invalidated.
# Allows in-flight requests using the old credential to complete.
DEFAULT_GRACE_PERIOD = 300  # 5 minutes

# Maximum consecutive rotation failures before alerting.
MAX_CONSECUTIVE_FAILURES = 3

# Jitter added to scheduled rotation times to prevent concurrent bursts.
DEFAULT_ROTATION_JITTER = 300  # 5 minutes

# Base delay (seconds) for exponential backoff between rotation retry attempts.
DEFAULT_RETRY_BACKOFF_SECONDS = 2

# Minimum wait between issuing a new secret and invalidating the old one
# during a staged rollout, allowing dependent services to pick up the change.
DEFAULT_STAGED_ROLLOUT_WAIT = 600  # 10 minutes

# Maximum time a secret may remain in the staging/pending state before it
# must be promoted to current or discarded and re-rotated.
DEFAULT_STAGING_TTL = 3600  # 1 hour
