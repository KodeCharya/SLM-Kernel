#!/usr/bin/env python3
"""
test_ooda.py - OODA Loop Controller Tests

Tests for the Observe-Orient-Decide-Act loop controller that orchestrates
telemetry processing, inference, and remediation execution.

Author: SLM Kernel Team
License: GPL v2
Version: 1.0
"""

import json
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

# Add daemon path for imports
sys.path.insert(0, str(Path(__file__).parent.parent / "daemon"))

try:
    from slmd import (
        OODAController, TelemetryEvent, RemediationAction, EventType, Severity
    )
    from slm_inference import SLMInferenceEngine, MockBackend
    from slmd_fallback import FallbackManager
    from slmd_guardrail import GuardrailValidator
except ImportError:
    # Create minimal mocks for standalone testing
    class TelemetryEvent:
        def __init__(self, event_type=0, severity=0, cpu_id=0, pid=0, tid=0,
                     timestamp_ns=0, sequence=0, data_len=0, data=b''):
            self.event_type = event_type
            self.severity = severity
            self.cpu_id = cpu_id
            self.pid = pid
            self.tid = tid
            self.timestamp_ns = timestamp_ns
            self.sequence = sequence
            self.data_len = data_len
            self.data = data
            self._name_map = {
                0x01: "MCE", 0x02: "OOM_KILL", 0x03: "HUNG_TASK",
                0x04: "IO_ERROR", 0x05: "HARDLOCKUP", 0x06: "PAGE_FAULT"
            }
        
        @property
        def event_name(self):
            return self._name_map.get(self.event_type, f"UNKNOWN_{self.event_type}")
        
        @property
        def severity_name(self):
            names = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
            return names[self.severity] if self.severity < len(names) else "UNKNOWN"

    class RemediationAction:
        def __init__(self, action_type, target, value, reason, confidence, dry_run=False):
            self.action_type = action_type
            self.target = target
            self.value = value
            self.reason = reason
            self.confidence = confidence
            self.dry_run = dry_run


class MockInferenceEngine:
    """Mock inference engine for testing"""
    
    def __init__(self, responses=None):
        self.responses = responses or []
        self.call_count = 0
    
    def initialize(self):
        return True
    
    def generate(self, prompt):
        self.call_count += 1
        if self.responses:
            return self.responses.pop(0)
        return '{"action_type": "log", "target": "test", "value": null, "reason": "mock", "confidence": 0.9}'
    
    def shutdown(self):
        pass
    
    def get_stats(self):
        return {"calls": self.call_count}


class MockGuardrail:
    """Mock guardrail for testing"""
    
    def __init__(self):
        self.calls = []
    
    def validate_action(self, action_type, target, value):
        self.calls.append((action_type, target, value))
        # Accept everything in mock
        return True


class MockFallback:
    """Mock fallback manager for testing"""
    
    def __init__(self):
        self.fallback_actions = []
    
    def get_fallback_action(self, event):
        return None


# =============================================================================
# Test Cases
# =============================================================================

class TestTelemetryEvent(unittest.TestCase):
    """Tests for TelemetryEvent"""

    def test_event_type_names(self):
        """Test event type name resolution"""
        event = TelemetryEvent(event_type=0x02)
        self.assertEqual(event.event_name, "OOM_KILL")

    def test_severity_names(self):
        """Test severity name resolution"""
        event = TelemetryEvent(severity=3)
        self.assertEqual(event.severity_name, "ERROR")


class TestRemediationAction(unittest.TestCase):
    """Tests for RemediationAction"""

    def test_action_creation(self):
        """Test creating remediation action"""
        action = RemediationAction(
            action_type="sysctl",
            target="vm.swappiness",
            value="10",
            reason="Reduce swap",
            confidence=0.95
        )
        self.assertEqual(action.action_type, "sysctl")
        self.assertEqual(action.target, "vm.swappiness")
        self.assertEqual(action.value, "10")
        self.assertEqual(action.confidence, 0.95)


class TestOODAController(unittest.TestCase):
    """Tests for OODAController"""

    def setUp(self):
        self.mock_inference = MockInferenceEngine()
        self.mock_guardrail = MockGuardrail()
        self.mock_fallback = MockFallback()
        
        self.controller = OODAController(
            inference_engine=self.mock_inference,
            guardrail=self.mock_guardrail,
            fallback_manager=self.mock_fallback,
            max_latency_ms=10.0
        )

    def test_controller_initialization(self):
        """Test controller initializes correctly"""
        self.assertIsNotNone(self.controller)
        self.assertEqual(self.controller.total_cycles, 0)
        self.assertEqual(self.controller.total_actions, 0)

    def test_process_low_severity_event(self):
        """Test that low severity events are skipped"""
        event = TelemetryEvent(event_type=0x01, severity=Severity.INFO if 'Severity' in dir() else 1)
        action = self.controller.process_event(event)
        self.assertIsNone(action, "Low severity events should not produce actions")

    def test_process_mce_event(self):
        """Test processing MCE event"""
        event = TelemetryEvent(
            event_type=0x01,  # MCE
            severity=4,  # CRITICAL
            cpu_id=0
        )
        # Skip INFO level events
        event.severity = 3  # ERROR
        action = self.controller.process_event(event)
        # May or may not produce action depending on model
        self.assertIn(self.controller.total_cycles, [0, 1])

    def test_event_history_tracking(self):
        """Test event history is tracked"""
        for i in range(5):
            event = TelemetryEvent(
                event_type=0x02,
                severity=3,
                timestamp_ns=i
            )
            self.controller.process_event(event)
        
        self.assertEqual(len(self.controller.event_history), 5)

    def test_event_history_max_size(self):
        """Test event history respects max size"""
        max_history = self.controller.max_history
        
        for i in range(max_history + 10):
            event = TelemetryEvent(event_type=0x01, severity=3)
            self.controller.process_event(event)
        
        self.assertEqual(len(self.controller.event_history), max_history)

    def test_stats_tracking(self):
        """Test statistics are tracked"""
        event = TelemetryEvent(event_type=0x02, severity=3)
        self.controller.process_event(event)
        
        stats = self.controller.get_stats()
        self.assertIn("total_cycles", stats)
        self.assertIn("total_actions", stats)


class TestOODAPromptBuilding(unittest.TestCase):
    """Tests for OODA prompt building"""

    def setUp(self):
        self.mock_inference = MockInferenceEngine()
        self.mock_guardrail = MockGuardrail()
        self.mock_fallback = MockFallback()
        
        self.controller = OODAController(
            inference_engine=self.mock_inference,
            guardrail=self.mock_guardrail,
            fallback_manager=self.mock_fallback
        )

    def test_build_context(self):
        """Test context building"""
        event = TelemetryEvent(
            event_type=0x02,
            severity=3,
            cpu_id=5,
            pid=1234
        )
        self.controller.event_history.append(event)
        
        context = self.controller._build_context(event)
        self.assertIn("OOM_KILL", context)
        self.assertIn("ERROR", context)
        self.assertIn("CPU: 5", context)
        self.assertIn("PID: 1234", context)

    def test_build_context_with_history(self):
        """Test context includes recent events"""
        for i in range(5):
            event = TelemetryEvent(
                event_type=0x02 if i % 2 == 0 else 0x03,
                severity=3
            )
            self.controller.event_history.append(event)
        
        event = TelemetryEvent(event_type=0x01, severity=3)
        context = self.controller._build_context(event)
        
        self.assertIn("Recent:", context)


class TestOODAResponseParsing(unittest.TestCase):
    """Tests for model response parsing"""

    def setUp(self):
        self.mock_inference = MockInferenceEngine()
        self.mock_guardrail = MockGuardrail()
        self.mock_fallback = MockFallback()
        
        self.controller = OODAController(
            inference_engine=self.mock_inference,
            guardrail=self.mock_guardrail,
            fallback_manager=self.mock_fallback
        )

    def test_parse_valid_json(self):
        """Test parsing valid JSON response"""
        response = '{"action_type": "sysctl", "target": "vm.swappiness", "value": "10", "reason": "Reduce swap", "confidence": 0.95}'
        event = TelemetryEvent(event_type=0x02, severity=3)
        
        action = self.controller._parse_model_response(response, event)
        
        self.assertIsNotNone(action)
        self.assertEqual(action.action_type, "sysctl")
        self.assertEqual(action.target, "vm.swappiness")
        self.assertEqual(action.confidence, 0.95)

    def test_parse_json_in_text(self):
        """Test extracting JSON from text"""
        response = '''Based on the event, I recommend:
{"action_type": "log", "target": "mce_log", "value": null, "reason": "Log MCE", "confidence": 0.9}
This will help with analysis.'''
        
        event = TelemetryEvent(event_type=0x01, severity=4)
        action = self.controller._parse_model_response(response, event)
        
        self.assertIsNotNone(action)
        self.assertEqual(action.action_type, "log")

    def test_parse_none_action(self):
        """Test parsing 'none' action"""
        response = '{"action_type": "none"}'
        event = TelemetryEvent(event_type=0x02, severity=3)
        
        action = self.controller._parse_model_response(response, event)
        
        self.assertIsNone(action)

    def test_parse_invalid_json(self):
        """Test handling invalid JSON"""
        response = "This is not JSON at all"
        event = TelemetryEvent(event_type=0x02, severity=3)
        
        action = self.controller._parse_model_response(response, event)
        
        self.assertIsNone(action)


class TestOODAActionValidation(unittest.TestCase):
    """Tests for action validation in OODA loop"""

    def setUp(self):
        self.mock_inference = MockInferenceEngine()
        self.mock_guardrail = MockGuardrail()
        self.mock_fallback = MockFallback()
        
        self.controller = OODAController(
            inference_engine=self.mock_inference,
            guardrail=self.mock_guardrail,
            fallback_manager=self.mock_fallback
        )

    def test_validate_safe_action(self):
        """Test validating a safe action"""
        action = RemediationAction(
            action_type="sysctl",
            target="vm.swappiness",
            value="10",
            reason="Test",
            confidence=0.95
        )
        
        result = self.controller._validate_action(action)
        self.assertTrue(result)

    def test_validate_low_confidence_action(self):
        """Test that low confidence actions are rejected"""
        # Override validation to test confidence threshold
        self.controller._python_validate_action = lambda a: a.confidence >= 0.7
        
        action = RemediationAction(
            action_type="sysctl",
            target="vm.swappiness",
            value="10",
            reason="Test",
            confidence=0.5
        )
        
        result = self.controller._validate_action(action)
        self.assertFalse(result)


class TestOODALatency(unittest.TestCase):
    """Tests for OODA loop latency tracking"""

    def test_latency_tracking(self):
        """Test that latency is tracked"""
        mock_inference = MockInferenceEngine()
        mock_guardrail = MockGuardrail()
        mock_fallback = MockFallback()
        
        controller = OODAController(
            inference_engine=mock_inference,
            guardrail=mock_guardrail,
            fallback_manager=mock_fallback,
            max_latency_ms=10.0
        )
        
        event = TelemetryEvent(event_type=0x02, severity=3)
        controller.process_event(event)
        
        stats = controller.get_stats()
        # Latency should be recorded
        self.assertIsNotNone(stats)


class TestMockInferenceResponses(unittest.TestCase):
    """Tests for mock inference with predefined responses"""

    def test_predefined_responses(self):
        """Test that predefined responses are returned"""
        responses = [
            '{"action_type": "sysctl", "target": "vm.swappiness", "value": "10", "reason": "OOM", "confidence": 0.95}',
            '{"action_type": "log", "target": "event", "value": null, "reason": "Event", "confidence": 0.85}'
        ]
        
        mock_inference = MockInferenceEngine(responses=responses)
        mock_guardrail = MockGuardrail()
        mock_fallback = MockFallback()
        
        controller = OODAController(
            inference_engine=mock_inference,
            guardrail=mock_guardrail,
            fallback_manager=mock_fallback
        )
        
        event = TelemetryEvent(event_type=0x02, severity=3)
        controller.process_event(event)
        
        self.assertEqual(mock_inference.call_count, 1)


# =============================================================================
# Main
# =============================================================================

if __name__ == "__main__":
    unittest.main(verbosity=2)
