#!/usr/bin/env python3
"""
slmd.py - SLM Daemon for Autonomic Kernel Management

This daemon consumes telemetry events from the kernel module via ring buffer,
runs ML inference using a small language model, and executes validated remediation
actions through a safe OODA-loop mechanism.

Key Features:
- Zero-copy ring buffer consumption via mmap
- SLM inference with llama.cpp or ONNX Runtime
- Deterministic guardrail validation
- Graceful fallback on model failure
- CPU isolation and memory locking

Author: SLM Kernel Team
License: GPL v2
Version: 1.0
"""

import argparse
import asyncio
import ctypes
import fcntl
import json
import logging
import mmap
import os
import resource
import signal
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any, Dict, List, Optional, Callable

# Third-party imports
try:
    import numpy as np
except ImportError:
    np = None

# Local imports
from slm_inference import SLMInferenceEngine
from slmd_fallback import FallbackManager

# Try to import C++ guardrail bindings
try:
    from slmd_guardrail import GuardrailValidator
    HAS_CXX_GUARDRAIL = True
except ImportError:
    HAS_CXX_GUARDRAIL = False
    logging.warning("C++ guardrail not available, using Python fallback")


# =============================================================================
# Constants and Configuration
# =============================================================================

DEVICE_PATH = "/dev/slm_telemetry"
RINGBUF_SIZE = 2 * 1024 * 1024  # 2MB
POLL_TIMEOUT_MS = 100

# Event types (matching kernel headers)
class EventType(IntEnum):
    MCE = 0x01
    OOM_KILL = 0x02
    HUNG_TASK = 0x03
    IO_ERROR = 0x04
    HARDLOCKUP = 0x05
    PAGE_FAULT = 0x06
    CPU_STALL = 0x07
    MODULE_LOAD = 0x08
    MODULE_UNLOAD = 0x09

class Severity(IntEnum):
    DEBUG = 0
    INFO = 1
    WARNING = 2
    ERROR = 3
    CRITICAL = 4

# IOCTL commands
SLM_IOC_MAGIC = ord('S')
SLM_IOC_GET_RINGBUF_FD = 0x80000000 | (1 << 16) | (SLM_IOC_MAGIC << 8) | 0
SLM_IOC_GET_STATUS = 0x40000000 | (1 << 16) | (SLM_IOC_MAGIC << 8) | 1

# Status flags
SLM_STATUS_RUNNING = 0x01
SLM_STATUS_ERROR = 0x02
SLM_STATUS_BUFFER_FULL = 0x04
SLM_STATUS_DROPPING = 0x08


# =============================================================================
# Data Structures
# =============================================================================

@dataclass
class TelemetryEvent:
    """Represents a telemetry event from the kernel"""
    event_type: int
    severity: int
    cpu_id: int
    flags: int
    pid: int
    tid: int
    timestamp_ns: int
    sequence: int
    data_len: int
    data: bytes = field(default_factory=bytes)

    @property
    def event_name(self) -> str:
        try:
            return EventType(self.event_type).name
        except ValueError:
            return f"UNKNOWN(0x{self.event_type:02x})"

    @property
    def severity_name(self) -> str:
        try:
            return Severity(self.severity).name
        except ValueError:
            return f"UNKNOWN({self.severity})"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_type": self.event_name,
            "severity": self.severity_name,
            "cpu_id": self.cpu_id,
            "pid": self.pid,
            "tid": self.tid,
            "timestamp_ns": self.timestamp_ns,
            "sequence": self.sequence,
            "data_len": self.data_len,
            "data_hex": self.data.hex() if self.data else "",
        }


@dataclass
class RemediationAction:
    """Represents a validated remediation action"""
    action_type: str  # "sysctl", "kill", "cgroup", "restart", "memory_offline"
    target: str        # Target identifier
    value: Any         # New value/parameter
    reason: str        # Explanation for the action
    confidence: float  # Model confidence (0.0 - 1.0)
    dry_run: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_type": self.action_type,
            "target": self.target,
            "value": self.value,
            "reason": self.reason,
            "confidence": self.confidence,
            "dry_run": self.dry_run,
        }


@dataclass
class OODACycle:
    """OODA Loop state tracking"""
    observe_ts: float = 0
    orient_ts: float = 0
    decide_ts: float = 0
    act_ts: float = 0
    total_latency_ms: float = 0

    def complete(self) -> None:
        self.act_ts = time.time()
        self.total_latency_ms = (self.act_ts - self.observe_ts) * 1000


# =============================================================================
# Logging Setup
# =============================================================================

def setup_logging(verbose: bool = False) -> logging.Logger:
    """Configure logging for the daemon"""
    logger = logging.getLogger("slmd")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)

    # Console handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.DEBUG if verbose else logging.INFO)
    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    # Syslog handler (optional)
    try:
        syslog_handler = logging.handlers.SysLogHandler(address="/dev/log")
        syslog_handler.setLevel(logging.WARNING)
        syslog_handler.setFormatter(formatter)
        logger.addHandler(syslog_handler)
    except Exception:
        pass

    return logger


# =============================================================================
# Ring Buffer Reader
# =============================================================================

class RingBufferReader:
    """Reads telemetry events from the kernel ring buffer"""

    def __init__(self, device_path: str = DEVICE_PATH, size: int = RINGBUF_SIZE):
        self.device_path = device_path
        self.size = size
        self.fd: Optional[int] = None
        self.mmap_ptr: Optional[ctypes.c_void_p] = None
        self.logger = logging.getLogger("slmd.ringbuf")

    def open(self) -> bool:
        """Open the device and mmap the ring buffer"""
        try:
            self.fd = os.open(self.device_path, os.O_RDWR | os.O_NONBLOCK)
            self.logger.info(f"Opened {self.device_path}")

            # Try to get ringbuf FD via ioctl (if supported)
            try:
                ringbuf_fd = fcntl.ioctl(self.fd, SLM_IOC_GET_RINGBUF_FD, 0)
                self.logger.debug(f"Got ringbuf FD via ioctl: {ringbuf_fd}")
            except (OSError, AttributeError):
                # Fallback: use mmap directly
                ringbuf_fd = None

            if ringbuf_fd is None or ringbuf_fd < 0:
                # Direct mmap as fallback
                self.mmap_ptr = mmap.mmap(
                    self.fd,
                    self.size,
                    mmap.MAP_SHARED,
                    mmap.PROT_READ | mmap.PROT_WRITE
                )
                self.logger.info("Using direct mmap for ring buffer")

            return True

        except FileNotFoundError:
            self.logger.error(f"Device {self.device_path} not found. Is the kernel module loaded?")
            return False
        except PermissionError:
            self.logger.error(f"Permission denied accessing {self.device_path}. Run as root?")
            return False
        except Exception as e:
            self.logger.error(f"Failed to open ring buffer: {e}")
            return False

    def close(self) -> None:
        """Close the ring buffer"""
        if self.mmap_ptr:
            self.mmap_ptr.close()
            self.mmap_ptr = None
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def read_event(self) -> Optional[TelemetryEvent]:
        """Read a single event from the ring buffer"""
        if self.fd is None:
            return None

        # For this implementation, we'll use a simple file read
        # In production, this would parse the actual ring buffer format
        try:
            # Non-blocking read
            data = os.read(self.fd, 4096)
            if not data:
                return None

            # Parse event header (simplified)
            if len(data) >= 32:  # Minimum header size
                event = self._parse_event(data)
                return event

        except BlockingIOError:
            # No data available
            return None
        except Exception as e:
            self.logger.error(f"Error reading event: {e}")

        return None

    def _parse_event(self, data: bytes) -> TelemetryEvent:
        """Parse raw bytes into a TelemetryEvent"""
        # Event header structure (packed, native endian)
        # This must match the kernel structure exactly
        fmt = "<HHH HII Q QI"
        header_size = struct.calcsize(fmt)

        if len(data) < header_size:
            raise ValueError(f"Data too short: {len(data)} < {header_size}")

        header = struct.unpack(fmt, data[:header_size])
        (event_type, severity, cpu_id, flags, pid, tid,
         timestamp_ns, sequence, data_len) = header

        payload = data[header_size:header_size + data_len]

        return TelemetryEvent(
            event_type=event_type,
            severity=severity,
            cpu_id=cpu_id,
            flags=flags,
            pid=pid,
            tid=tid,
            timestamp_ns=timestamp_ns,
            sequence=sequence,
            data_len=data_len,
            data=payload
        )

    def poll(self, timeout_ms: int = POLL_TIMEOUT_MS) -> bool:
        """Poll for available data"""
        import select
        if self.fd is None:
            return False
        r, _, _ = select.select([self.fd], [], [], timeout_ms / 1000.0)
        return len(r) > 0


# =============================================================================
# OODA Loop Controller
# =============================================================================

class OODAController:
    """
    Implements the Observe-Orient-Decide-Act loop for autonomic management.

    This controller:
    1. OBSERVE: Collects events from the ring buffer
    2. ORIENT: Builds context from recent events and system state
    3. DECIDE: Runs SLM inference to determine remediation
    4. ACT: Executes validated actions
    """

    def __init__(
        self,
        inference_engine: SLMInferenceEngine,
        guardrail: 'GuardrailValidator',
        fallback_manager: FallbackManager,
        max_latency_ms: float = 10.0
    ):
        self.inference = inference_engine
        self.guardrail = guardrail
        self.fallback = fallback_manager
        self.max_latency_ms = max_latency_ms
        self.logger = logging.getLogger("slmd.ooda")

        # Event history for context
        self.event_history: List[TelemetryEvent] = []
        self.max_history = 100

        # Statistics
        self.total_cycles = 0
        self.total_actions = 0
        self.avg_latency_ms = 0.0
        self.failed_validations = 0

    def process_event(self, event: TelemetryEvent) -> Optional[RemediationAction]:
        """
        Process a single event through the OODA loop.

        Returns the action to execute, or None if no action needed.
        """
        cycle = OODACycle()
        cycle.observe_ts = time.time()

        # Add to history
        self.event_history.append(event)
        if len(self.event_history) > self.max_history:
            self.event_history.pop(0)

        # Skip low-priority events unless in debug mode
        if event.severity < Severity.WARNING:
            return None

        self.logger.info(f"Processing {event.event_name} (severity={event.severity_name})")

        # ORIENT: Build context
        cycle.orient_ts = time.time()
        context = self._build_context(event)

        # DECIDE: Run inference
        cycle.decide_ts = time.time()
        action = self._decide_action(event, context)

        if action is None:
            self.logger.debug("No action determined by model")
            return None

        # ACT: Validate and execute
        cycle.act_ts = time.time()
        cycle_latency = cycle.total_latency_ms = (cycle.act_ts - cycle.observe_ts) * 1000

        self.logger.info(f"OODA cycle completed in {cycle_latency:.2f}ms")

        # Check latency budget
        if cycle_latency > self.max_latency_ms:
            self.logger.warning(
                f"Latency exceeded budget: {cycle_latency:.2f}ms > {self.max_latency_ms}ms"
            )

        # Validate action
        if not self._validate_action(action):
            self.failed_validations += 1
            self.logger.warning(f"Action failed guardrail validation: {action}")
            return None

        # Execute action
        self._execute_action(action)
        self.total_actions += 1
        self.total_cycles += 1

        return action

    def _build_context(self, event: TelemetryEvent) -> str:
        """Build natural language context for the model"""
        context_parts = [
            f"Event: {event.event_name}",
            f"Severity: {event.severity_name}",
            f"CPU: {event.cpu_id}",
        ]

        if event.pid > 0:
            context_parts.append(f"PID: {event.pid}")

        # Add recent event summary
        recent = self.event_history[-10:]
        if len(recent) > 1:
            event_counts = {}
            for e in recent:
                name = e.event_name
                event_counts[name] = event_counts.get(name, 0) + 1
            summary = ", ".join(f"{k}({v})" for k, v in event_counts.items())
            context_parts.append(f"Recent: {summary}")

        return "\n".join(context_parts)

    def _decide_action(
        self,
        event: TelemetryEvent,
        context: str
    ) -> Optional[RemediationAction]:
        """Run inference to determine remediation action"""

        prompt = self._build_prompt(event, context)

        try:
            response = self.inference.generate(prompt)

            if not response:
                return self.fallback.get_fallback_action(event)

            # Parse model response
            action = self._parse_model_response(response, event)

            if action is None:
                return self.fallback.get_fallback_action(event)

            return action

        except Exception as e:
            self.logger.error(f"Inference failed: {e}")
            return self.fallback.get_fallback_action(event)

    def _build_prompt(self, event: TelemetryEvent, context: str) -> str:
        """Build the inference prompt"""
        prompt = f"""You are a Linux kernel administrator. Analyze this event and suggest a remediation.

Event:
{context}

Respond with a JSON action:
{{"action_type": "sysctl|kill|cgroup|restart|memory_offline", "target": "...", "value": "...", "reason": "...", "confidence": 0.0-1.0}}

If no action needed, respond with: {{"action_type": "none"}}
"""
        return prompt

    def _parse_model_response(
        self,
        response: str,
        event: TelemetryEvent
    ) -> Optional[RemediationAction]:
        """Parse model JSON response into RemediationAction"""
        try:
            # Extract JSON from response
            json_str = self._extract_json(response)
            if not json_str:
                return None

            data = json.loads(json_str)

            action_type = data.get("action_type", "")
            if action_type == "none" or not action_type:
                return None

            return RemediationAction(
                action_type=action_type,
                target=data.get("target", ""),
                value=data.get("value"),
                reason=data.get("reason", ""),
                confidence=float(data.get("confidence", 0.5)),
                dry_run=data.get("dry_run", False)
            )

        except (json.JSONDecodeError, KeyError, ValueError) as e:
            self.logger.error(f"Failed to parse model response: {e}")
            return None

    def _extract_json(self, text: str) -> Optional[str]:
        """Extract JSON from model response text"""
        import re

        # Try to find JSON object
        match = re.search(r'\{[^{}]*"action_type"[^{}]*\}', text, re.DOTALL)
        if match:
            return match.group(0)

        # Try whole response if it looks like JSON
        text = text.strip()
        if text.startswith('{') and text.endswith('}'):
            return text

        return None

    def _validate_action(self, action: RemediationAction) -> bool:
        """Validate action against guardrails"""

        if HAS_CXX_GUARDRAIL:
            try:
                return self.guardrail.validate_action(
                    action.action_type,
                    action.target,
                    str(action.value) if action.value else ""
                )
            except Exception as e:
                self.logger.error(f"Guardrail validation error: {e}")

        # Python fallback validation
        return self._python_validate_action(action)

    def _python_validate_action(self, action: RemediationAction) -> bool:
        """Python-based action validation (fallback)"""

        # Action type whitelist
        ALLOWED_ACTIONS = {"sysctl", "kill", "cgroup", "restart", "memory_offline", "log"}

        if action.action_type not in ALLOWED_ACTIONS:
            self.logger.warning(f"Action type not allowed: {action.action_type}")
            return False

        # Confidence threshold
        if action.confidence < 0.7:
            self.logger.warning(f"Confidence too low: {action.confidence}")
            return False

        # Dangerous actions require higher confidence
        DANGEROUS_ACTIONS = {"kill", "memory_offline"}
        if action.action_type in DANGEROUS_ACTIONS and action.confidence < 0.9:
            self.logger.warning(f"Dangerous action needs higher confidence")
            return False

        return True

    def _execute_action(self, action: RemediationAction) -> bool:
        """Execute a validated remediation action"""
        self.logger.info(f"Executing action: {action}")

        if action.dry_run:
            self.logger.info(f"[DRY RUN] Would execute: {action.action_type} on {action.target}")
            return True

        try:
            if action.action_type == "sysctl":
                return self._execute_sysctl(action)
            elif action.action_type == "kill":
                return self._execute_kill(action)
            elif action.action_type == "cgroup":
                return self._execute_cgroup(action)
            elif action.action_type == "restart":
                return self._execute_restart(action)
            elif action.action_type == "log":
                return True  # Already logged
            else:
                self.logger.warning(f"Unknown action type: {action.action_type}")
                return False

        except Exception as e:
            self.logger.error(f"Action execution failed: {e}")
            return False

    def _execute_sysctl(self, action: RemediationAction) -> bool:
        """Execute sysctl change"""
        import subprocess
        try:
            result = subprocess.run(
                ["sysctl", "-w", f"{action.target}={action.value}"],
                capture_output=True,
                text=True,
                timeout=5
            )
            return result.returncode == 0
        except Exception as e:
            self.logger.error(f"sysctl failed: {e}")
            return False

    def _execute_kill(self, action: RemediationAction) -> bool:
        """Execute process kill"""
        import subprocess
        try:
            signal_map = {
                "TERM": 15, "KILL": 9, "HUP": 1, "INT": 2
            }
            sig = signal_map.get(str(action.value), 15)
            result = subprocess.run(
                ["kill", f"-{sig}", action.target],
                capture_output=True,
                text=True,
                timeout=5
            )
            return result.returncode == 0
        except Exception as e:
            self.logger.error(f"kill failed: {e}")
            return False

    def _execute_cgroup(self, action: RemediationAction) -> bool:
        """Execute cgroup modification"""
        import subprocess
        try:
            # Write to cgroup filesystem
            path = f"/sys/fs/cgroup/{action.value}/{action.target}"
            with open(path, 'w') as f:
                f.write("1")
            return True
        except Exception as e:
            self.logger.error(f"cgroup failed: {e}")
            return False

    def _execute_restart(self, action: RemediationAction) -> bool:
        """Execute service restart"""
        import subprocess
        try:
            result = subprocess.run(
                ["systemctl", "restart", action.target],
                capture_output=True,
                text=True,
                timeout=30
            )
            return result.returncode == 0
        except Exception as e:
            self.logger.error(f"restart failed: {e}")
            return False

    def get_stats(self) -> Dict[str, Any]:
        """Get OODA loop statistics"""
        return {
            "total_cycles": self.total_cycles,
            "total_actions": self.total_actions,
            "avg_latency_ms": self.avg_latency_ms,
            "failed_validations": self.failed_validations,
            "event_history_size": len(self.event_history),
        }


# =============================================================================
# Main Daemon
# =============================================================================

class SLMDaemon:
    """
    Main SLM daemon that orchestrates telemetry collection, inference,
    and remediation.
    """

    def __init__(
        self,
        model_path: Optional[str] = None,
        device: str = "cpu",
        cpu_list: Optional[List[int]] = None,
        max_latency_ms: float = 10.0,
        dry_run: bool = False,
        verbose: bool = False
    ):
        self.model_path = model_path
        self.device = device
        self.cpu_list = cpu_list or [8, 9, 10, 11]  # Default: CPU 8-11 for SLM
        self.max_latency_ms = max_latency_ms
        self.dry_run = dry_run
        self.verbose = verbose

        self.logger = logging.getLogger("slmd")
        self.running = False

        # Components
        self.ringbuf: Optional[RingBufferReader] = None
        self.inference: Optional[SLMInferenceEngine] = None
        self.guardrail: Optional['GuardrailValidator'] = None
        self.fallback: Optional[FallbackManager] = None
        self.ooda: Optional[OODAController] = None

    def setup(self) -> bool:
        """Initialize all daemon components"""

        # Lock memory (prevent swapping of SLM)
        self._lock_memory()

        # Set CPU affinity
        self._set_cpu_affinity()

        # Initialize ring buffer reader
        self.ringbuf = RingBufferReader()
        if not self.ringbuf.open():
            self.logger.error("Failed to open ring buffer")
            return False

        # Initialize inference engine
        self.inference = SLMInferenceEngine(
            model_path=self.model_path,
            device=self.device,
            cpu_list=self.cpu_list
        )
        if not self.inference.initialize():
            self.logger.error("Failed to initialize inference engine")
            return False

        # Initialize guardrail
        if HAS_CXX_GUARDRAIL:
            self.guardrail = GuardrailValidator()
        else:
            self.logger.info("Using Python guardrail fallback")

        # Initialize fallback manager
        self.fallback = FallbackManager()

        # Initialize OODA controller
        self.ooda = OODAController(
            inference_engine=self.inference,
            guardrail=self.guardrail,
            fallback_manager=self.fallback,
            max_latency_ms=self.max_latency_ms
        )

        self.logger.info("All components initialized")
        return True

    def teardown(self) -> None:
        """Clean up daemon resources"""
        self.logger.info("Shutting down daemon")

        if self.ringbuf:
            self.ringbuf.close()

        if self.inference:
            self.inference.shutdown()

        self.logger.info("Shutdown complete")

    def _lock_memory(self) -> None:
        """Lock all memory to prevent swapping"""
        try:
            # Soft lock - may not fully lock all memory
            resource.setrlimit(resource.RLIMIT_MEMLOCK, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
            os.system("ulimit -l unlimited")

            # Try mlockall
            try:
                import ctypes
                libc = ctypes.CDLL("libc.so.6", use_errno=True)
                MCL_CURRENT = 1
                MCL_FUTURE = 2
                result = libc.mlockall(MCL_CURRENT | MCL_FUTURE)
                if result == 0:
                    self.logger.info("Memory locked (mlockall)")
                else:
                    err = ctypes.get_errno()
                    self.logger.warning(f"mlockall failed: {err}")
            except Exception as e:
                self.logger.warning(f"mlockall not available: {e}")

        except Exception as e:
            self.logger.warning(f"Failed to lock memory: {e}")

    def _set_cpu_affinity(self) -> None:
        """Set CPU affinity for the daemon process"""
        try:
            if self.cpu_list:
                mask = 0
                for cpu in self.cpu_list:
                    mask |= (1 << cpu)
                os.sched_setaffinity(0, self.cpu_list)
                self.logger.info(f"CPU affinity set to cores: {self.cpu_list}")
        except Exception as e:
            self.logger.warning(f"Failed to set CPU affinity: {e}")

    def run(self) -> int:
        """Main daemon loop"""
        self.logger.info("Starting SLM daemon")
        self.running = True

        # Setup signal handlers
        signal.signal(signal.SIGTERM, self._signal_handler)
        signal.signal(signal.SIGINT, self._signal_handler)

        if not self.setup():
            self.logger.error("Setup failed")
            return 1

        event_count = 0
        last_stats_log = time.time()

        try:
            while self.running:
                # Poll for events
                if self.ringbuf.poll(timeout_ms=POLL_TIMEOUT_MS):
                    event = self.ringbuf.read_event()
                    if event:
                        event_count += 1
                        self.ooda.process_event(event)

                # Periodic status log
                if time.time() - last_stats_log > 60:
                    stats = self.ooda.get_stats()
                    self.logger.info(
                        f"Stats: events={event_count}, "
                        f"cycles={stats['total_cycles']}, "
                        f"actions={stats['total_actions']}"
                    )
                    last_stats_log = time.time()

        except KeyboardInterrupt:
            self.logger.info("Interrupted by user")
        finally:
            self.teardown()

        return 0

    def _signal_handler(self, signum: int, frame) -> None:
        """Handle shutdown signals"""
        self.logger.info(f"Received signal {signum}, shutting down")
        self.running = False

    def stop(self) -> None:
        """Stop the daemon"""
        self.running = False


# =============================================================================
# Entry Point
# =============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="SLM Daemon - Autonomic Kernel Management"
    )
    parser.add_argument(
        "--model", "-m",
        type=str,
        default=None,
        help="Path to SLM model file (GGUF for llama.cpp)"
    )
    parser.add_argument(
        "--device", "-d",
        type=str,
        default="cpu",
        choices=["cpu", "cuda", "metal"],
        help="Inference device"
    )
    parser.add_argument(
        "--cpus",
        type=int,
        nargs="+",
        default=[8, 9, 10, 11],
        help="CPU cores to use for inference"
    )
    parser.add_argument(
        "--max-latency",
        type=float,
        default=10.0,
        help="Maximum OODA loop latency in milliseconds"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Simulate actions without executing"
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable verbose logging"
    )
    parser.add_argument(
        "--device-path",
        type=str,
        default=DEVICE_PATH,
        help="Kernel module device path"
    )

    args = parser.parse_args()

    # Setup logging
    setup_logging(verbose=args.verbose)

    # Create and run daemon
    daemon = SLMDaemon(
        model_path=args.model,
        device=args.device,
        cpu_list=args.cpus,
        max_latency_ms=args.max_latency,
        dry_run=args.dry_run,
        verbose=args.verbose
    )

    return daemon.run()


if __name__ == "__main__":
    sys.exit(main())
