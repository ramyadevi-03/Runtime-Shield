"""SQLite-backed approval, replay, and synthetic execution state for A2A dev."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import re
import sqlite3
from typing import Callable
from uuid import uuid4

from src.a2a.approval import (
    ApprovalAction,
    ApproverAuthenticationError,
    ApprovalRecord,
    ApprovalStateError,
    ApprovalStatus,
    ApprovedOperation,
    ApproverAuthenticator,
    InMemoryApprovalWorkflow,
    PendingApprovalContext,
    SimulatedApprover,
    operation_fingerprint,
)
from src.a2a.authorization import TrustedA2AApproval
from src.a2a.decision import DecisionStatus
from src.a2a.delegation import (
    DelegationRequest,
    ReplayClaim,
    ReplayGuard,
)
from src.a2a.gateway_adapter import GatewayPolicyRiskDecision
from src.a2a.telemetry import A2ATelemetryAdapter
from src.a2a.tool_mapping import ConstrainedToolRequest


logger = logging.getLogger(__name__)
_FINGERPRINT_PATTERN = re.compile(r"\A[0-9a-f]{64}\Z")
_EXECUTION_STATES = frozenset({"EXECUTING", "SUCCEEDED", "FAILED", "UNKNOWN"})


class PersistentStateError(RuntimeError):
    """Persistent development state could not be read or changed safely."""


def default_development_database_path() -> Path:
    configured = os.environ.get("A2A_DEV_STATE_DB")
    if configured:
        return Path(configured).expanduser()
    local_app_data = os.environ.get("LOCALAPPDATA")
    root = (
        Path(local_app_data)
        if local_app_data
        else Path.home() / ".local" / "share"
    )
    return root / "RuntimeShieldA2A" / "phase4h.sqlite3"


@dataclass(frozen=True)
class PersistedGatewayDecision:
    decision: GatewayPolicyRiskDecision
    operation_fingerprint: str


class PersistentDevelopmentState(ReplayGuard):
    """Atomic SQLite state shared by isolated Agent B workers and restarts."""

    def __init__(
        self,
        database_path: str | Path | None = None,
        *,
        max_replay_entries: int = 10_000,
        busy_timeout_seconds: float = 10.0,
    ) -> None:
        super().__init__(max_entries=max_replay_entries)
        if busy_timeout_seconds <= 0:
            raise ValueError("SQLite busy timeout must be positive")
        configured_path = (
            database_path
            if database_path is not None
            else default_development_database_path()
        )
        self.database_path = Path(configured_path).expanduser().resolve()
        repository_root = Path(__file__).resolve().parents[2]
        try:
            self.database_path.relative_to(repository_root)
        except ValueError:
            pass
        else:
            raise ValueError("development state database must be outside the repository")
        self._busy_timeout_seconds = busy_timeout_seconds
        try:
            self.database_path.parent.mkdir(parents=True, exist_ok=True)
            self._initialize()
        except (OSError, sqlite3.Error) as exc:
            logger.error("Persistent A2A development storage initialization failed")
            raise PersistentStateError("development_storage_unavailable") from exc

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(
            str(self.database_path),
            timeout=self._busy_timeout_seconds,
            isolation_level=None,
        )
        connection.row_factory = sqlite3.Row
        connection.execute(
            f"PRAGMA busy_timeout={int(self._busy_timeout_seconds * 1000)}"
        )
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA synchronous=FULL")
        return connection

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _initialize(self) -> None:
        with closing(self._connect()) as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL CHECK (
                        status IN ('PENDING', 'APPROVED', 'DENIED', 'EXPIRED', 'CONSUMED')
                    ),
                    approval_type TEXT NOT NULL CHECK (
                        approval_type IN ('a2a', 'tool_boundary')
                    ),
                    request_id TEXT NOT NULL,
                    grant_id TEXT NOT NULL,
                    initiating_user_id TEXT NOT NULL,
                    source_agent_id TEXT NOT NULL,
                    workload_identity TEXT NOT NULL,
                    target_agent_id TEXT NOT NULL,
                    operation_fingerprint TEXT NOT NULL CHECK (
                        length(operation_fingerprint) = 64
                    ),
                    context_json TEXT NOT NULL,
                    operation_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    approver_id TEXT,
                    approver_permissions_json TEXT NOT NULL,
                    approved_at TEXT,
                    reason_code TEXT NOT NULL,
                    UNIQUE (request_id, grant_id, approval_type)
                );
                CREATE TABLE IF NOT EXISTS replay_claims (
                    identifier TEXT PRIMARY KEY,
                    expires_at_ns INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS replay_claims_expiry
                    ON replay_claims(expires_at_ns);
                CREATE TABLE IF NOT EXISTS gateway_pending (
                    request_id TEXT NOT NULL,
                    grant_id TEXT NOT NULL,
                    operation_fingerprint TEXT NOT NULL CHECK (
                        length(operation_fingerprint) = 64
                    ),
                    status TEXT NOT NULL,
                    reason_code TEXT NOT NULL,
                    policy_id TEXT NOT NULL,
                    effective_permissions_json TEXT NOT NULL,
                    risk_delta INTEGER NOT NULL,
                    risk_classification TEXT NOT NULL,
                    quarantine INTEGER NOT NULL CHECK (quarantine IN (0, 1)),
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (request_id, grant_id)
                );
                CREATE TABLE IF NOT EXISTS executions (
                    request_id TEXT PRIMARY KEY,
                    grant_id TEXT NOT NULL UNIQUE,
                    source_agent_id TEXT NOT NULL,
                    target_agent_id TEXT NOT NULL,
                    workload_identity TEXT NOT NULL,
                    operation_fingerprint TEXT NOT NULL CHECK (
                        length(operation_fingerprint) = 64
                    ),
                    state TEXT NOT NULL CHECK (
                        state IN ('EXECUTING', 'SUCCEEDED', 'FAILED', 'UNKNOWN')
                    ),
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )

    @staticmethod
    def _now_iso() -> str:
        return datetime.now(timezone.utc).isoformat()

    def claim(
        self,
        request_id,
        grant_id,
        retain_until_ns: int,
        now_ns: int,
    ) -> ReplayClaim:
        identifiers = (str(request_id), str(grant_id))
        try:
            with self._transaction() as connection:
                connection.execute(
                    "DELETE FROM replay_claims WHERE expires_at_ns <= ?",
                    (now_ns,),
                )
                existing = connection.execute(
                    "SELECT 1 FROM replay_claims "
                    "WHERE identifier IN (?, ?) LIMIT 1",
                    identifiers,
                ).fetchone()
                if existing is not None:
                    return ReplayClaim.REPLAY
                count = connection.execute(
                    "SELECT COUNT(*) FROM replay_claims"
                ).fetchone()[0]
                if count + 2 > self._max_entries:
                    return ReplayClaim.FULL
                connection.executemany(
                    "INSERT INTO replay_claims(identifier, expires_at_ns) "
                    "VALUES (?, ?)",
                    [
                        (identifiers[0], retain_until_ns),
                        (identifiers[1], retain_until_ns),
                    ],
                )
            return ReplayClaim.CLAIMED
        except sqlite3.Error as exc:
            logger.error("Persistent A2A replay claim failed")
            raise PersistentStateError("replay_storage_unavailable") from exc

    def save_gateway_decision(
        self,
        request: ConstrainedToolRequest,
        decision: GatewayPolicyRiskDecision,
    ) -> None:
        operation = ApprovedOperation(
            action=request.action,
            resource=request.resource,
            target_agent_id=request.target_agent_id,
            tool_name=request.tool_name,
            arguments=request.arguments,
            effective_permissions=decision.effective_permissions,
        )
        fingerprint = operation_fingerprint(operation)
        try:
            with self._transaction() as connection:
                connection.execute(
                    """
                    INSERT INTO gateway_pending(
                        request_id, grant_id, operation_fingerprint, status,
                        reason_code, policy_id, effective_permissions_json,
                        risk_delta, risk_classification, quarantine, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(request_id, grant_id) DO UPDATE SET
                        operation_fingerprint=excluded.operation_fingerprint,
                        status=excluded.status,
                        reason_code=excluded.reason_code,
                        policy_id=excluded.policy_id,
                        effective_permissions_json=excluded.effective_permissions_json,
                        risk_delta=excluded.risk_delta,
                        risk_classification=excluded.risk_classification,
                        quarantine=excluded.quarantine,
                        updated_at=excluded.updated_at
                    """,
                    (
                        request.request_id,
                        request.grant_id,
                        fingerprint,
                        decision.status.value,
                        decision.reason_code,
                        decision.policy_id,
                        json.dumps(
                            sorted(decision.effective_permissions),
                            separators=(",", ":"),
                        ),
                        decision.risk_delta,
                        decision.risk_classification,
                        int(decision.quarantine),
                        self._now_iso(),
                    ),
                )
        except sqlite3.Error as exc:
            logger.error("Persistent Gateway approval context write failed")
            raise PersistentStateError("gateway_state_unavailable") from exc

    def load_gateway_decision(
        self, request_id: str, grant_id: str
    ) -> PersistedGatewayDecision | None:
        try:
            with closing(self._connect()) as connection:
                row = connection.execute(
                    "SELECT * FROM gateway_pending "
                    "WHERE request_id=? AND grant_id=?",
                    (request_id, grant_id),
                ).fetchone()
        except sqlite3.Error as exc:
            logger.error("Persistent Gateway approval context read failed")
            raise PersistentStateError("gateway_state_unavailable") from exc
        if row is None:
            return None
        try:
            fingerprint = row["operation_fingerprint"]
            if _FINGERPRINT_PATTERN.fullmatch(fingerprint) is None:
                raise ValueError("invalid operation fingerprint")
            permissions = json.loads(row["effective_permissions_json"])
            if not isinstance(permissions, list):
                raise ValueError("invalid permission snapshot")
            decision = GatewayPolicyRiskDecision(
                status=DecisionStatus(row["status"]),
                reason_code=row["reason_code"],
                policy_id=row["policy_id"],
                effective_permissions=frozenset(permissions),
                risk_delta=row["risk_delta"],
                risk_classification=row["risk_classification"],
                quarantine=bool(row["quarantine"]),
            )
            return PersistedGatewayDecision(decision, fingerprint)
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            logger.error("Persistent Gateway approval context is invalid")
            raise PersistentStateError("gateway_state_corrupt") from exc

    def clear_gateway_decision(self, request_id: str, grant_id: str) -> None:
        try:
            with self._transaction() as connection:
                connection.execute(
                    "DELETE FROM gateway_pending WHERE request_id=? AND grant_id=?",
                    (request_id, grant_id),
                )
        except sqlite3.Error as exc:
            logger.error("Persistent Gateway approval context cleanup failed")
            raise PersistentStateError("gateway_state_unavailable") from exc

    def claim_execution(self, request: ConstrainedToolRequest) -> bool:
        operation = ApprovedOperation(
            action=request.action,
            resource=request.resource,
            target_agent_id=request.target_agent_id,
            tool_name=request.tool_name,
            arguments=request.arguments,
            effective_permissions=request.delegated_scopes,
        )
        try:
            with self._transaction() as connection:
                existing = connection.execute(
                    "SELECT 1 FROM executions "
                    "WHERE request_id=? OR grant_id=? LIMIT 1",
                    (request.request_id, request.grant_id),
                ).fetchone()
                if existing is not None:
                    return False
                now = self._now_iso()
                connection.execute(
                    """
                    INSERT INTO executions(
                        request_id, grant_id, source_agent_id, target_agent_id,
                        workload_identity, operation_fingerprint, state,
                        created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, 'EXECUTING', ?, ?)
                    """,
                    (
                        request.request_id,
                        request.grant_id,
                        request.source_agent_id,
                        request.target_agent_id,
                        request.workload_identity,
                        operation_fingerprint(operation),
                        now,
                        now,
                    ),
                )
            return True
        except sqlite3.IntegrityError:
            return False
        except sqlite3.Error as exc:
            logger.error("Persistent synthetic execution claim failed")
            raise PersistentStateError("execution_state_unavailable") from exc

    def finish_execution(
        self, request_id: str, grant_id: str, state: str
    ) -> None:
        if state not in _EXECUTION_STATES - {"EXECUTING"}:
            raise ValueError("execution state transition is invalid")
        try:
            with self._transaction() as connection:
                cursor = connection.execute(
                    """
                    UPDATE executions SET state=?, updated_at=?
                    WHERE request_id=? AND grant_id=? AND state='EXECUTING'
                    """,
                    (state, self._now_iso(), request_id, grant_id),
                )
                if cursor.rowcount != 1:
                    raise PersistentStateError("execution_state_transition_invalid")
        except sqlite3.Error as exc:
            logger.error("Persistent synthetic execution completion failed")
            raise PersistentStateError("execution_state_unavailable") from exc

    def execution_state(self, request_id: str, grant_id: str) -> str | None:
        try:
            with closing(self._connect()) as connection:
                row = connection.execute(
                    "SELECT state FROM executions WHERE request_id=? AND grant_id=?",
                    (request_id, grant_id),
                ).fetchone()
        except sqlite3.Error as exc:
            logger.error("Persistent synthetic execution state read failed")
            raise PersistentStateError("execution_state_unavailable") from exc
        return None if row is None else str(row["state"])


class PersistentApprovalWorkflow(InMemoryApprovalWorkflow):
    """SQLite approval records with single-use atomic status transitions."""

    def __init__(
        self,
        state: PersistentDevelopmentState,
        approver_authenticator: ApproverAuthenticator,
        *,
        telemetry: A2ATelemetryAdapter | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        super().__init__(
            approver_authenticator,
            telemetry=telemetry,
            clock=clock,
        )
        self._state = state

    async def create_pending(
        self, context: PendingApprovalContext, operation: ApprovedOperation
    ) -> ApprovalRecord:
        now = self._now()
        self._validate_operation(context, operation)
        if context.expires_at <= now:
            raise ApprovalStateError("approval_expired")
        fingerprint = operation_fingerprint(operation)
        record: ApprovalRecord
        try:
            with self._state._transaction() as connection:
                row = connection.execute(
                    """
                    SELECT * FROM approvals
                    WHERE request_id=? AND grant_id=? AND approval_type=?
                    """,
                    (context.request_id, context.grant_id, context.phase),
                ).fetchone()
                if row is not None:
                    record = self._record_from_row(row)
                    if (
                        record.context != context
                        or record.operation_fingerprint != fingerprint
                    ):
                        raise ApprovalStateError("approval_context_conflict")
                    return record
                record = ApprovalRecord(
                    approval_id=str(uuid4()),
                    status=ApprovalStatus.PENDING,
                    context=context,
                    operation=operation,
                    created_at=now,
                    updated_at=now,
                )
                self._insert_record(connection, record)
        except ApprovalStateError:
            raise
        except (sqlite3.Error, ValueError) as exc:
            logger.error("Persistent approval creation failed")
            raise ApprovalStateError("approval_storage_unavailable") from exc
        self._emit(record, "PENDING", "approval_created")
        return record

    async def get(self, approval_id: str) -> ApprovalRecord:
        now = self._now()
        expired: ApprovalRecord | None = None
        try:
            with self._state._transaction() as connection:
                row = connection.execute(
                    "SELECT * FROM approvals WHERE approval_id=?",
                    (approval_id,),
                ).fetchone()
                if row is None:
                    raise ApprovalStateError("approval_not_found")
                record = self._record_from_row(row)
                if self._is_expired(record, now):
                    expired = self._expired_record(record, now)
                    self._update_record(connection, expired)
                    record = expired
        except ApprovalStateError:
            raise
        except (sqlite3.Error, ValueError) as exc:
            logger.error("Persistent approval lookup failed")
            raise ApprovalStateError("approval_storage_unavailable") from exc
        if expired is not None:
            self._emit(expired, ApprovalStatus.EXPIRED.value, "approval_expired")
        return record

    async def decide(
        self,
        approval_id: str,
        credential: str,
        action: ApprovalAction,
        *,
        approved_operation: ApprovedOperation | None = None,
        approved_operation_fingerprint: str | None = None,
    ) -> ApprovalRecord:
        now = self._now()
        if not isinstance(action, ApprovalAction):
            raise ApprovalStateError("invalid_approval_action")
        approver = self._authenticate_approver(credential, now)
        supplied_fingerprint = approved_operation_fingerprint
        if approved_operation is not None:
            calculated = operation_fingerprint(approved_operation)
            if supplied_fingerprint is not None and supplied_fingerprint != calculated:
                raise ApprovalStateError("approved_operation_mismatch")
            supplied_fingerprint = calculated

        expired: ApprovalRecord | None = None
        updated: ApprovalRecord | None = None
        state_error: ApprovalStateError | None = None
        try:
            with self._state._transaction() as connection:
                row = connection.execute(
                    "SELECT * FROM approvals WHERE approval_id=?",
                    (approval_id,),
                ).fetchone()
                if row is None:
                    raise ApprovalStateError("approval_not_found")
                record = self._record_from_row(row)
                if self._is_expired(record, now):
                    expired = self._expired_record(record, now)
                    self._update_record(connection, expired)
                    state_error = ApprovalStateError("approval_not_pending")
                elif record.status is not ApprovalStatus.PENDING:
                    state_error = ApprovalStateError("approval_not_pending")
                elif approver.user_id == record.context.initiating_user_id:
                    state_error = ApprovalStateError("approver_must_be_independent")
                elif action is ApprovalAction.APPROVE and (
                    supplied_fingerprint != record.operation_fingerprint
                ):
                    state_error = ApprovalStateError("approved_operation_mismatch")
                elif action is ApprovalAction.DENY and (
                    supplied_fingerprint is not None
                    and supplied_fingerprint != record.operation_fingerprint
                ):
                    state_error = ApprovalStateError("approved_operation_mismatch")
                else:
                    next_status = (
                        ApprovalStatus.APPROVED
                        if action is ApprovalAction.APPROVE
                        else ApprovalStatus.DENIED
                    )
                    reason_code = (
                        "human_approved"
                        if action is ApprovalAction.APPROVE
                        else "human_denied"
                    )
                    updated = replace(
                        record,
                        status=next_status,
                        updated_at=now,
                        approver_id=approver.user_id,
                        approver_permissions=approver.permissions,
                        approved_at=now if action is ApprovalAction.APPROVE else None,
                        reason_code=reason_code,
                    )
                    cursor = connection.execute(
                        """
                        UPDATE approvals
                        SET status=?, updated_at=?, approver_id=?,
                            approver_permissions_json=?, approved_at=?, reason_code=?
                        WHERE approval_id=? AND status='PENDING'
                        """,
                        (
                            updated.status.value,
                            updated.updated_at.isoformat(),
                            updated.approver_id,
                            json.dumps(sorted(updated.approver_permissions)),
                            (
                                updated.approved_at.isoformat()
                                if updated.approved_at is not None
                                else None
                            ),
                            updated.reason_code,
                            approval_id,
                        ),
                    )
                    if cursor.rowcount != 1:
                        updated = None
                        state_error = ApprovalStateError("approval_not_pending")
        except ApprovalStateError:
            raise
        except (sqlite3.Error, ValueError) as exc:
            logger.error("Persistent approval decision failed")
            raise ApprovalStateError("approval_storage_unavailable") from exc
        if expired is not None:
            self._emit(expired, ApprovalStatus.EXPIRED.value, "approval_expired")
        if state_error is not None:
            raise state_error
        if updated is None:
            raise ApprovalStateError("approval_not_pending")
        self._emit(updated, updated.status.value, updated.reason_code)
        return updated

    async def consume(
        self,
        approval_id: str,
        original_request: DelegationRequest,
        verified_context: PendingApprovalContext,
        operation: ApprovedOperation,
    ) -> ApprovalRecord:
        now = self._now()
        expired: ApprovalRecord | None = None
        state_error: ApprovalStateError | None = None
        updated: ApprovalRecord | None = None
        try:
            with self._state._transaction() as connection:
                row = connection.execute(
                    "SELECT * FROM approvals WHERE approval_id=?",
                    (approval_id,),
                ).fetchone()
                if row is None:
                    raise ApprovalStateError("approval_not_found")
                record = self._record_from_row(row)
                if self._is_expired(record, now):
                    expired = self._expired_record(record, now)
                    self._update_record(connection, expired)
                    state_error = ApprovalStateError("approval_not_approved")
                elif record.status is not ApprovalStatus.APPROVED:
                    state_error = ApprovalStateError("approval_not_approved")
                elif not self._request_matches(record.context, original_request):
                    state_error = ApprovalStateError("approval_context_mismatch")
                elif not self._verified_context_matches(
                    record.context, verified_context
                ):
                    state_error = ApprovalStateError("approval_identity_mismatch")
                elif operation_fingerprint(operation) != record.operation_fingerprint:
                    state_error = ApprovalStateError("approved_operation_mismatch")
                else:
                    updated = replace(
                        record,
                        status=ApprovalStatus.CONSUMED,
                        updated_at=now,
                        reason_code="approval_consumed",
                    )
                    cursor = connection.execute(
                        """
                        UPDATE approvals SET status='CONSUMED', updated_at=?,
                            reason_code='approval_consumed'
                        WHERE approval_id=? AND status='APPROVED'
                        """,
                        (now.isoformat(), approval_id),
                    )
                    if cursor.rowcount != 1:
                        updated = None
                        state_error = ApprovalStateError("approval_not_approved")
        except ApprovalStateError:
            raise
        except (sqlite3.Error, ValueError) as exc:
            logger.error("Persistent approval consumption failed")
            raise ApprovalStateError("approval_storage_unavailable") from exc
        if expired is not None:
            self._emit(expired, ApprovalStatus.EXPIRED.value, "approval_expired")
        if state_error is not None:
            raise state_error
        if updated is None:
            raise ApprovalStateError("approval_not_approved")
        self._emit(updated, ApprovalStatus.CONSUMED.value, "approval_consumed")
        return updated

    async def invalidate(self, approval_id: str, reason_code: str) -> None:
        now = self._now()
        expired: ApprovalRecord | None = None
        updated: ApprovalRecord | None = None
        try:
            with self._state._transaction() as connection:
                row = connection.execute(
                    "SELECT * FROM approvals WHERE approval_id=?",
                    (approval_id,),
                ).fetchone()
                if row is None:
                    return
                record = self._record_from_row(row)
                if self._is_expired(record, now):
                    expired = self._expired_record(record, now)
                    self._update_record(connection, expired)
                elif record.status is ApprovalStatus.APPROVED:
                    updated = replace(
                        record,
                        status=ApprovalStatus.DENIED,
                        updated_at=now,
                        reason_code=reason_code,
                    )
                    connection.execute(
                        """
                        UPDATE approvals SET status='DENIED', updated_at=?,
                            reason_code=?
                        WHERE approval_id=? AND status='APPROVED'
                        """,
                        (now.isoformat(), reason_code, approval_id),
                    )
        except (sqlite3.Error, ValueError) as exc:
            logger.error("Persistent approval invalidation failed")
            raise ApprovalStateError("approval_storage_unavailable") from exc
        if expired is not None:
            self._emit(expired, ApprovalStatus.EXPIRED.value, "approval_expired")
        if updated is not None:
            self._emit(updated, ApprovalStatus.DENIED.value, reason_code)

    def _authenticate_approver(
        self, credential: str, now: datetime
    ) -> SimulatedApprover:
        try:
            approver = self._approver_authenticator.authenticate(credential, now)
        except ApproverAuthenticationError as exc:
            raise ApprovalStateError("approver_authentication_failed") from exc
        except Exception as exc:
            raise ApprovalStateError(
                "approver_authentication_unavailable"
            ) from exc
        if not isinstance(approver, SimulatedApprover):
            raise ApprovalStateError("approver_identity_invalid")
        if (
            approver.expires_at <= now
            or "a2a:approve" not in approver.permissions
        ):
            raise ApprovalStateError("approver_authority_invalid")
        return approver

    @staticmethod
    def _is_expired(record: ApprovalRecord, now: datetime) -> bool:
        return (
            record.status in {ApprovalStatus.PENDING, ApprovalStatus.APPROVED}
            and record.context.expires_at <= now
        )

    @staticmethod
    def _expired_record(
        record: ApprovalRecord, now: datetime
    ) -> ApprovalRecord:
        return replace(
            record,
            status=ApprovalStatus.EXPIRED,
            updated_at=now,
            reason_code="approval_expired",
        )

    def _insert_record(
        self, connection: sqlite3.Connection, record: ApprovalRecord
    ) -> None:
        context = record.context
        operation = record.operation
        connection.execute(
            """
            INSERT INTO approvals(
                approval_id, status, approval_type, request_id, grant_id,
                initiating_user_id, source_agent_id, workload_identity,
                target_agent_id, operation_fingerprint, context_json,
                operation_json, created_at, updated_at, expires_at, approver_id,
                approver_permissions_json, approved_at, reason_code
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.approval_id,
                record.status.value,
                context.phase,
                context.request_id,
                context.grant_id,
                context.initiating_user_id,
                context.source_agent_id,
                context.workload_identity,
                context.target_agent_id,
                record.operation_fingerprint,
                _encode_context(context),
                json.dumps(
                    {
                        "action": operation.action,
                        "resource": operation.resource,
                        "target_agent_id": operation.target_agent_id,
                        "tool_name": operation.tool_name,
                        "effective_permissions": sorted(
                            operation.effective_permissions
                        ),
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ),
                record.created_at.isoformat(),
                record.updated_at.isoformat(),
                context.expires_at.isoformat(),
                record.approver_id,
                json.dumps(sorted(record.approver_permissions)),
                record.approved_at.isoformat() if record.approved_at else None,
                record.reason_code,
            ),
        )

    def _update_record(
        self, connection: sqlite3.Connection, record: ApprovalRecord
    ) -> None:
        connection.execute(
            "UPDATE approvals SET status=?, updated_at=?, reason_code=? "
            "WHERE approval_id=?",
            (
                record.status.value,
                record.updated_at.isoformat(),
                record.reason_code,
                record.approval_id,
            ),
        )

    @staticmethod
    def _record_from_row(row: sqlite3.Row) -> ApprovalRecord:
        try:
            context = _decode_context(row["context_json"])
            operation_data = json.loads(row["operation_json"])
            permissions = operation_data["effective_permissions"]
            if not isinstance(permissions, list):
                raise ValueError("approval permissions are invalid")
            operation = ApprovedOperation(
                action=operation_data["action"],
                resource=operation_data["resource"],
                target_agent_id=operation_data["target_agent_id"],
                tool_name=operation_data["tool_name"],
                arguments={},
                effective_permissions=frozenset(permissions),
            )
            fingerprint = row["operation_fingerprint"]
            if _FINGERPRINT_PATTERN.fullmatch(fingerprint) is None:
                raise ValueError("approval operation fingerprint is invalid")
            approver_permissions = json.loads(row["approver_permissions_json"])
            if not isinstance(approver_permissions, list):
                raise ValueError("approver permissions are invalid")
            if (
                context.request_id != row["request_id"]
                or context.grant_id != row["grant_id"]
                or context.phase != row["approval_type"]
                or context.initiating_user_id != row["initiating_user_id"]
                or context.source_agent_id != row["source_agent_id"]
                or context.target_agent_id != row["target_agent_id"]
                or context.workload_identity != row["workload_identity"]
                or operation.action != context.action
                or operation.resource != context.resource
                or operation.target_agent_id != context.target_agent_id
            ):
                raise ValueError("approval row context is inconsistent")
            return ApprovalRecord(
                approval_id=row["approval_id"],
                status=ApprovalStatus(row["status"]),
                context=context,
                operation=operation,
                created_at=datetime.fromisoformat(row["created_at"]),
                updated_at=datetime.fromisoformat(row["updated_at"]),
                approver_id=row["approver_id"],
                approver_permissions=frozenset(approver_permissions),
                approved_at=(
                    datetime.fromisoformat(row["approved_at"])
                    if row["approved_at"] is not None
                    else None
                ),
                reason_code=row["reason_code"],
                operation_fingerprint=fingerprint,
            )
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise ValueError("persistent approval record is invalid") from exc


def _encode_context(context: PendingApprovalContext) -> str:
    trusted = context.a2a_approval
    trusted_data = None
    if trusted is not None:
        trusted_data = {
            "approval_id": trusted.approval_id,
            "status": trusted.status,
            "approver_id": trusted.approver_id,
            "approver_permissions": sorted(trusted.approver_permissions),
            "approver_authenticated": trusted.approver_authenticated,
            "approved_at": trusted.approved_at.isoformat(),
            "request_id": trusted.request_id,
            "grant_id": trusted.grant_id,
            "initiating_user_id": trusted.initiating_user_id,
            "source_agent_id": trusted.source_agent_id,
            "workload_identity": trusted.workload_identity,
            "target_agent_id": trusted.target_agent_id,
            "audience": trusted.audience,
            "action": trusted.action,
            "resource": trusted.resource,
            "scopes": sorted(trusted.scopes),
            "expires_at": trusted.expires_at.isoformat(),
            "approved_operation_digest": trusted.approved_operation_digest,
        }
    return json.dumps(
        {
            "request_id": context.request_id,
            "grant_id": context.grant_id,
            "initiating_user_id": context.initiating_user_id,
            "source_agent_id": context.source_agent_id,
            "workload_identity": context.workload_identity,
            "target_agent_id": context.target_agent_id,
            "audience": context.audience,
            "action": context.action,
            "resource": context.resource,
            "delegated_scopes": sorted(context.delegated_scopes),
            "effective_permissions": sorted(context.effective_permissions),
            "issued_at": context.issued_at.isoformat(),
            "expires_at": context.expires_at.isoformat(),
            "trace_id": context.trace_id,
            "phase": context.phase,
            "policy_id": context.policy_id,
            "reason_code": context.reason_code,
            "a2a_approval": trusted_data,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def _decode_context(value: str) -> PendingApprovalContext:
    data = json.loads(value)
    if not isinstance(data, dict):
        raise ValueError("approval context is invalid")
    trusted_data = data["a2a_approval"]
    trusted = (
        TrustedA2AApproval(
            approval_id=trusted_data["approval_id"],
            status=trusted_data["status"],
            approver_id=trusted_data["approver_id"],
            approver_permissions=frozenset(trusted_data["approver_permissions"]),
            approver_authenticated=trusted_data["approver_authenticated"],
            approved_at=datetime.fromisoformat(trusted_data["approved_at"]),
            request_id=trusted_data["request_id"],
            grant_id=trusted_data["grant_id"],
            initiating_user_id=trusted_data["initiating_user_id"],
            source_agent_id=trusted_data["source_agent_id"],
            workload_identity=trusted_data["workload_identity"],
            target_agent_id=trusted_data["target_agent_id"],
            audience=trusted_data["audience"],
            action=trusted_data["action"],
            resource=trusted_data["resource"],
            scopes=frozenset(trusted_data["scopes"]),
            expires_at=datetime.fromisoformat(trusted_data["expires_at"]),
            approved_operation_digest=trusted_data["approved_operation_digest"],
        )
        if trusted_data is not None
        else None
    )
    return PendingApprovalContext(
        request_id=data["request_id"],
        grant_id=data["grant_id"],
        initiating_user_id=data["initiating_user_id"],
        source_agent_id=data["source_agent_id"],
        workload_identity=data["workload_identity"],
        target_agent_id=data["target_agent_id"],
        audience=data["audience"],
        action=data["action"],
        resource=data["resource"],
        delegated_scopes=frozenset(data["delegated_scopes"]),
        effective_permissions=frozenset(data["effective_permissions"]),
        issued_at=datetime.fromisoformat(data["issued_at"]),
        expires_at=datetime.fromisoformat(data["expires_at"]),
        trace_id=data["trace_id"],
        phase=data["phase"],
        policy_id=data["policy_id"],
        reason_code=data["reason_code"],
        a2a_approval=trusted,
    )
