"""Import-safe Runtime Shield risk engine used by the Gateway bridge."""

from __future__ import annotations

import logging
import os
import threading
import time
from collections.abc import Callable
from typing import Any


_logger = logging.getLogger(__name__)


class FraudDetectionEngine:
    def __init__(
        self,
        learning_mode: bool = False,
        *,
        start_decay_thread: bool = True,
        log_fn: Callable[[str], None] | None = None,
    ) -> None:
        self.agent_risk_scores: dict[str, int] = {}
        self.user_risk_scores: dict[str, int] = {}
        self.last_calls: dict[str, tuple[str, dict[str, Any], float]] = {}
        self.last_activity: dict[str, float] = {}
        self.lock = threading.Lock()
        self.RISK_THRESHOLD = 200
        self.QUARANTINE_THRESHOLD = 500
        self.HONEYPOT_PENALTY = 100
        self.learning_mode = learning_mode
        self.DECAY_RATE = 10
        self.DECAY_INTERVAL = 30
        self._log = log_fn or _logger.info
        if start_decay_thread:
            threading.Thread(target=self._decay_loop, daemon=True).start()

    def record_honeypot_hit(
        self, agent: str, user_id: str | None = None, risk_delta: int | None = None
    ) -> tuple[int, bool]:
        now = time.time()
        with self.lock:
            if agent not in self.agent_risk_scores:
                self.agent_risk_scores[agent] = 0
            risk_increase = 0 if self.learning_mode else max(
                0,
                risk_delta if risk_delta is not None else self.HONEYPOT_PENALTY,
            )
            self.agent_risk_scores[agent] += risk_increase
            self.last_activity[agent] = now

            if user_id:
                if user_id not in self.user_risk_scores:
                    self.user_risk_scores[user_id] = 0
                self.user_risk_scores[user_id] += risk_increase
                self.last_activity[user_id] = now

            score = self.agent_risk_scores[agent]
            if user_id:
                score = max(score, self.user_risk_scores[user_id])
            return score, score >= self.QUARANTINE_THRESHOLD

    def _decay_loop(self) -> None:
        while True:
            time.sleep(10)
            now = time.time()
            with self.lock:
                all_ids = list(self.agent_risk_scores) + list(
                    self.user_risk_scores
                )
                for entry in set(all_ids):
                    if entry not in self.last_activity:
                        continue

                    elapsed = now - self.last_activity[entry]
                    if elapsed >= self.DECAY_INTERVAL:
                        if entry in self.agent_risk_scores:
                            old_score = self.agent_risk_scores[entry]
                            if old_score > 0:
                                self.agent_risk_scores[entry] = max(
                                    0, old_score - self.DECAY_RATE
                                )
                                self._log(
                                    f"Fraud Engine: Agent {entry} risk cooled "
                                    f"down from {old_score} to "
                                    f"{self.agent_risk_scores[entry]}"
                                )

                        if entry in self.user_risk_scores:
                            old_score = self.user_risk_scores[entry]
                            if old_score > 0:
                                self.user_risk_scores[entry] = max(
                                    0, old_score - self.DECAY_RATE
                                )
                                self._log(
                                    f"Fraud Engine: User {entry} risk cooled "
                                    f"down from {old_score} to "
                                    f"{self.user_risk_scores[entry]}"
                                )

                        self.last_activity[entry] = now

    def analyze(
        self,
        agent: str,
        decision: Any,
        tool_name: str | None = None,
        tool_args: dict[str, Any] | None = None,
        user_id: str | None = None,
        risk_delta_override: int | None = None,
    ) -> tuple[bool, str, str, str]:
        action_val = (
            decision.action.value
            if hasattr(decision.action, "value")
            else str(decision.action)
        )
        now = time.time()

        with self.lock:
            if agent not in self.agent_risk_scores:
                self.agent_risk_scores[agent] = 0
                self.last_activity[agent] = now

            if user_id and user_id not in self.user_risk_scores:
                self.user_risk_scores[user_id] = 0
                self.last_activity[user_id] = now

            risk_increase = 0
            if action_val == "deny":
                is_retry = False
                if tool_name and tool_args and agent in self.last_calls:
                    last_tool, last_args, last_time = self.last_calls[agent]
                    time_diff = now - last_time

                    current_args_norm = tool_args.copy()
                    last_args_norm = last_args.copy()

                    for args_dict in (current_args_norm, last_args_norm):
                        if "path" in args_dict:
                            args_dict["path"] = os.path.normpath(
                                args_dict["path"]
                            ).rstrip(os.path.sep)

                    if (
                        last_tool == tool_name
                        and last_args_norm == current_args_norm
                        and time_diff < 60
                    ):
                        is_retry = True
                        self._log(
                            f"Fraud Engine: Risk deduplicated for repeated "
                            f"call to {tool_name}"
                        )

                if not is_retry:
                    risk_increase = (
                        risk_delta_override
                        if risk_delta_override is not None
                        else 15
                    )

                if tool_name and tool_args:
                    self.last_calls[agent] = (tool_name, tool_args, now)

            elif action_val == "redact":
                risk_increase = (
                    risk_delta_override
                    if risk_delta_override is not None
                    else 10
                )

            if getattr(decision, "quarantine", False):
                self._log(
                    f"FRAUD ENGINE CRITICAL: Quarantine-eligible rule "
                    f"triggered by '{tool_name}' (agent: {agent})!"
                )

            if self.learning_mode:
                risk_increase = 0

            self.agent_risk_scores[agent] += risk_increase
            if user_id:
                self.user_risk_scores[user_id] += risk_increase

            self.last_activity[agent] = now
            if user_id:
                self.last_activity[user_id] = now

            current_score = self.agent_risk_scores[agent]
            if user_id:
                current_score = max(
                    current_score, self.user_risk_scores[user_id]
                )

            if current_score >= self.QUARANTINE_THRESHOLD:
                return (
                    True,
                    "deny",
                    f"Fraud Engine QUARANTINE: Risk Score ({current_score}) "
                    f"reached critical limit for agent identity {agent}.",
                    "critical",
                )
            if current_score >= self.RISK_THRESHOLD:
                return (
                    True,
                    "deny",
                    f"Fraud Engine Block: Risk Score ({current_score}) "
                    f"exceeded threshold ({self.RISK_THRESHOLD}).",
                    "critical",
                )

            severity = (
                decision.severity.value
                if hasattr(decision.severity, "value")
                else str(decision.severity)
            )
            return False, action_val, decision.reason, severity
