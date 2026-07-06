#!/usr/bin/env python3
"""
slmd_fallback.py - Fallback State Machine for SLM Daemon

This module implements a fallback state machine that provides deterministic
remediation actions when the SLM inference is unavailable or returns
ambiguous results.

The fallback system provides:
- Predefined action rules for critical events
- Escalation levels based on event frequency
- Graceful degradation modes
- Automatic recovery when SLM becomes available

Author: SLM Kernel Team
License: GPL v2
Version: 1.0
"""

import logging
import time
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Dict, List, Optional, Callable

from slm_inference import TelemetryEvent


# =============================================================================
# Fallback State Machine
# =============================================================================

class FallbackState(Enum):
    """Fallback system states"""
    NORMAL = auto()           # SLM is available, normal operation
    DEGRADED = auto()         # SLM slow or returning errors
    EMERGENCY = auto()        # SLM unavailable, using rules only
    RECOVERING = auto()       # SLM coming back online


class DegradationLevel(Enum):
    """System degradation levels"""
    NONE = 0
    LIGHT = 1                 # Some telemetry delayed
    MODERATE = 2             # Inference degraded
    SEVERE = 3               # Inference unavailable
    CRITICAL = 4             # Only emergency actions


@dataclass
class FallbackRule:
    """A predefined fallback rule for an event type"""
    event_type: str
    severity_min: int
    max_frequency_hz: float
    action_type: str
    action_target: str
    action_value: any
    reason: str
    requires_acknowledgment: bool = False


@dataclass
class FallbackAction:
    """An action to be taken by the fallback system"""
    action_type: str
    target: str
    value: any
    reason: str
    source: str = "fallback"
    confidence: float = 0.8


# =============================================================================
# Fallback Manager
# =============================================================================

class FallbackManager:
    """
    Manages fallback behavior when SLM inference is unavailable or unreliable.

    The fallback system uses a state machine to track system health and
    applies predefined rules based on event type and severity.
    """

    def __init__(self):
        self.logger = logging.getLogger("slmd.fallback")
        self.state = FallbackState.NORMAL
        self.degradation_level = DegradationLevel.NONE

        # Event tracking for frequency-based escalation
        self.event_counts: Dict[str, int] = {}
        self.event_timestamps: Dict[str, List[float]] = {}
        self.max_history = 100

        # Escalation tracking
        self.escalation_count = 0
        self.last_escalation = 0
        self.escalation_cooldown = 60  # seconds

        # Degradation tracking
        self.inference_errors = 0
        self.last_inference_error = 0
        self.max_inference_errors = 10

        # Predefined rules
        self.rules: List[FallbackRule] = []
        self._init_default_rules()

        # Callbacks for state changes
        self.state_change_callbacks: List[Callable[[FallbackState], None]] = []
        self.logger.info("Fallback manager initialized")

    def _init_default_rules(self) -> None:
        """Initialize default fallback rules"""

        # MCE rules - critical, immediate action
        self.rules.extend([
            FallbackRule(
                event_type="MCE",
                severity_min=3,
                max_frequency_hz=0.1,  # 1 per 10 seconds
                action_type="log",
                action_target="mce_log",
                action_value=None,
                reason="Machine Check Exception detected - logging for analysis",
                requires_acknowledgment=True
            ),
        ])

        # OOM kill rules
        self.rules.extend([
            FallbackRule(
                event_type="OOM_KILL",
                severity_min=3,
                max_frequency_hz=0.5,  # 1 per 2 seconds
                action_type="sysctl",
                action_target="vm.swappiness",
                action_value="10",
                reason="OOM kill detected - reducing swap tendency"
            ),
            FallbackRule(
                event_type="OOM_KILL",
                severity_min=4,
                max_frequency_hz=1.0,
                action_type="sysctl",
                action_target="vm.drop_caches",
                action_value="3",
                reason="Critical OOM - clearing page cache"
            ),
        ])

        # Hung task rules
        self.rules.extend([
            FallbackRule(
                event_type="HUNG_TASK",
                severity_min=2,
                max_frequency_hz=0.1,
                action_type="log",
                action_target="hung_task_log",
                action_value=None,
                reason="Hung task detected - monitoring"
            ),
        ])

        # I/O error rules
        self.rules.extend([
            FallbackRule(
                event_type="IO_ERROR",
                severity_min=3,
                max_frequency_hz=0.5,
                action_type="log",
                action_target="io_error_log",
                action_value=None,
                reason="I/O error detected - logging for analysis",
                requires_acknowledgment=True
            ),
        ])

        # Hardlockup rules
        self.rules.extend([
            FallbackRule(
                event_type="HARDLOCKUP",
                severity_min=4,
                max_frequency_hz=0.05,  # 1 per 20 seconds
                action_type="log",
                action_target="hardlockup_log",
                action_value=None,
                reason="Hard lockup detected - critical system issue",
                requires_acknowledgment=True
            ),
        ])

        self.logger.debug(f"Initialized {len(self.rules)} fallback rules")

    def get_fallback_action(self, event: TelemetryEvent) -> Optional[FallbackAction]:
        """
        Get a fallback action for an event when SLM is unavailable.

        Args:
            event: The telemetry event to handle

        Returns:
            FallbackAction to execute, or None if no action needed
        """
        # Check current state
        if self.state == FallbackState.NORMAL:
            # No fallback needed, SLM should handle it
            return None

        # Find applicable rules
        applicable_rules = [
            rule for rule in self.rules
            if rule.event_type == event.event_name
            and event.severity >= rule.severity_min
        ]

        if not applicable_rules:
            self.logger.debug(f"No fallback rule for {event.event_name}")
            return None

        # Check frequency limits
        for rule in applicable_rules:
            if self._check_frequency_limit(rule):
                return self._create_fallback_action(rule, event)

        return None

    def _check_frequency_limit(self, rule: FallbackRule) -> bool:
        """Check if we're within frequency limits for a rule"""
        now = time.time()
        event_key = f"{rule.event_type}_{rule.action_type}"

        # Initialize tracking if needed
        if event_key not in self.event_timestamps:
            self.event_timestamps[event_key] = []

        # Clean old timestamps (older than 1 hour)
        self.event_timestamps[event_key] = [
            ts for ts in self.event_timestamps[event_key]
            if now - ts < 3600
        ]

        # Count events in the last second
        recent_count = sum(
            1 for ts in self.event_timestamps[event_key]
            if now - ts < 1.0
        )

        # Check against max frequency
        if recent_count >= rule.max_frequency_hz:
            self.logger.debug(
                f"Frequency limit reached for {event_key}: "
                f"{recent_count}/s >= {rule.max_frequency_hz}/s"
            )
            return False

        # Record this event
        self.event_timestamps[event_key].append(now)
        return True

    def _create_fallback_action(
        self,
        rule: FallbackRule,
        event: TelemetryEvent
    ) -> FallbackAction:
        """Create a FallbackAction from a rule"""
        return FallbackAction(
            action_type=rule.action_type,
            target=rule.action_target,
            value=rule.action_value,
            reason=f"{rule.reason} [Fallback: state={self.state.name}]",
            source="fallback",
            confidence=0.8
        )

    def report_inference_error(self) -> None:
        """Report an inference error, may trigger state transition"""
        self.inference_errors += 1
        self.last_inference_error = time.time()

        if self.inference_errors >= self.max_inference_errors:
            self._transition_to(FallbackState.EMERGENCY)
            self.logger.warning(
                f"Too many inference errors ({self.inference_errors}), "
                "transitioning to EMERGENCY state"
            )

    def report_inference_success(self) -> None:
        """Report successful inference"""
        self.inference_errors = 0

        if self.state == FallbackState.EMERGENCY:
            self._transition_to(FallbackState.RECOVERING)
            self.logger.info("Inference recovered, transitioning to RECOVERING")

        elif self.state == FallbackState.RECOVERING:
            # Check if we can return to normal
            if self.inference_errors == 0:
                elapsed = time.time() - self.last_inference_error
                if elapsed > 300:  # 5 minutes without errors
                    self._transition_to(FallbackState.NORMAL)
                    self.logger.info("System recovered, transitioning to NORMAL")

    def report_inference_slow(self) -> None:
        """Report slow inference, may trigger degradation"""
        if self.state == FallbackState.NORMAL:
            self._transition_to(FallbackState.DEGRADED)
            self.logger.warning("Inference slow, transitioning to DEGRADED")

    def get_state(self) -> FallbackState:
        """Get current fallback state"""
        return self.state

    def get_degradation_level(self) -> DegradationLevel:
        """Get current degradation level"""
        return self.degradation_level

    def _transition_to(self, new_state: FallbackState) -> None:
        """Transition to a new state"""
        if new_state == self.state:
            return

        old_state = self.state
        self.state = new_state

        # Update degradation level
        self.degradation_level = self._get_degradation_for_state(new_state)

        self.logger.info(f"State transition: {old_state.name} -> {new_state.name}")

        # Notify callbacks
        for callback in self.state_change_callbacks:
            try:
                callback(new_state)
            except Exception as e:
                self.logger.error(f"State change callback failed: {e}")

    def _get_degradation_for_state(self, state: FallbackState) -> DegradationLevel:
        """Get degradation level for a state"""
        mapping = {
            FallbackState.NORMAL: DegradationLevel.NONE,
            FallbackState.DEGRADED: DegradationLevel.MODERATE,
            FallbackState.EMERGENCY: DegradationLevel.CRITICAL,
            FallbackState.RECOVERING: DegradationLevel.LIGHT,
        }
        return mapping.get(state, DegradationLevel.MODERATE)

    def register_state_change_callback(
        self,
        callback: Callable[[FallbackState], None]
    ) -> None:
        """Register a callback for state changes"""
        self.state_change_callbacks.append(callback)

    def reset(self) -> None:
        """Reset fallback state to normal"""
        self.state = FallbackState.NORMAL
        self.degradation_level = DegradationLevel.NONE
        self.event_counts.clear()
        self.event_timestamps.clear()
        self.escalation_count = 0
        self.inference_errors = 0
        self.logger.info("Fallback manager reset")

    def get_stats(self) -> Dict:
        """Get fallback statistics"""
        return {
            "state": self.state.name,
            "degradation_level": self.degradation_level.name,
            "inference_errors": self.inference_errors,
            "escalation_count": self.escalation_count,
            "active_rules": len(self.rules),
            "event_counts": dict(self.event_counts),
        }

    def execute_fallback_action(self, action: FallbackAction) -> bool:
        """
        Execute a fallback action.

        Args:
            action: The FallbackAction to execute

        Returns:
            True if action was executed successfully
        """
        self.logger.info(f"Executing fallback action: {action}")

        try:
            if action.action_type == "sysctl":
                return self._execute_sysctl(action)
            elif action.action_type == "kill":
                return self._execute_kill(action)
            elif action.action_type == "log":
                # Already logged, just acknowledge
                return True
            elif action.action_type == "cgroup":
                return self._execute_cgroup(action)
            else:
                self.logger.warning(f"Unknown fallback action type: {action.action_type}")
                return False

        except Exception as e:
            self.logger.error(f"Fallback action execution failed: {e}")
            return False

    def _execute_sysctl(self, action: FallbackAction) -> bool:
        """Execute sysctl fallback action"""
        import subprocess
        try:
            result = subprocess.run(
                ["sysctl", "-w", f"{action.target}={action.value}"],
                capture_output=True,
                text=True,
                timeout=5
            )
            success = result.returncode == 0
            if success:
                self.logger.info(f"sysctl {action.target}={action.value} succeeded")
            else:
                self.logger.error(f"sysctl failed: {result.stderr}")
            return success
        except Exception as e:
            self.logger.error(f"sysctl execution failed: {e}")
            return False

    def _execute_kill(self, action: FallbackAction) -> bool:
        """Execute kill fallback action"""
        import subprocess
        try:
            signal_num = 15  # SIGTERM
            if action.value == "KILL":
                signal_num = 9

            result = subprocess.run(
                ["kill", f"-{signal_num}", action.target],
                capture_output=True,
                text=True,
                timeout=5
            )
            success = result.returncode == 0
            if success:
                self.logger.info(f"kill -{signal_num} {action.target} succeeded")
            else:
                self.logger.error(f"kill failed: {result.stderr}")
            return success
        except Exception as e:
            self.logger.error(f"kill execution failed: {e}")
            return False

    def _execute_cgroup(self, action: FallbackAction) -> bool:
        """Execute cgroup fallback action"""
        try:
            path = f"/sys/fs/cgroup/{action.value}/{action.target}"
            with open(path, 'w') as f:
                f.write("1")
            self.logger.info(f"cgroup write to {path} succeeded")
            return True
        except Exception as e:
            self.logger.error(f"cgroup execution failed: {e}")
            return False


# =============================================================================
# Emergency Escalation
# =============================================================================

class EmergencyEscalator:
    """
    Handles emergency escalation when standard fallback is insufficient.

    Tracks repeated failures and increases action severity or scope
    when events are not being resolved.
    """

    def __init__(self, fallback_manager: FallbackManager):
        self.fallback = fallback_manager
        self.logger = logging.getLogger("slmd.escalator")
        self.unresolved_events: Dict[str, int] = {}
        self.escalation_threshold = 5

    def record_event(self, event_type: str) -> None:
        """Record an event for escalation tracking"""
        self.unresolved_events[event_type] = self.unresolved_events.get(event_type, 0) + 1

        if self.unresolved_events[event_type] >= self.escalation_threshold:
            self.logger.warning(
                f"Event {event_type} unresolved {self.unresolved_events[event_type]} times, "
                "escalating"
            )

    def resolve_event(self, event_type: str) -> None:
        """Mark an event as resolved"""
        if event_type in self.unresolved_events:
            del self.unresolved_events[event_type]

    def should_escalate(self, event_type: str) -> bool:
        """Check if an event type should be escalated"""
        return self.unresolved_events.get(event_type, 0) >= self.escalation_threshold

    def get_escalation_level(self, event_type: str) -> int:
        """Get current escalation level for an event type (0 = none)"""
        return min(self.unresolved_events.get(event_type, 0) // self.escalation_threshold, 3)
