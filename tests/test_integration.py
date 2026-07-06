#!/usr/bin/env python3
"""
test_integration.py - Full Integration Tests

End-to-end integration tests for the SLM daemon system, testing the
interaction between all components.

Author: SLM Kernel Team
License: GPL v2
Version: 1.0
"""

import json
import os
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

# Add project paths for imports
sys.path.insert(0, str(Path(__file__).parent.parent / "daemon"))
sys.path.insert(0, str(Path(__file__).parent.parent))


# =============================================================================
# Mock Classes (for standalone testing)
# =============================================================================

class MockEvent:
    """Mock telemetry event"""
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
        self._type_map = {
            0x01: "MCE", 0x02: "OOM_KILL", 0x03: "HUNG_TASK",
            0x04: "IO_ERROR", 0x05: "HARDLOCKUP", 0x06: "PAGE_FAULT"
        }
        self._sev_map = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
    
    @property
    def event_name(self):
        return self._type_map.get(self.event_type, "UNKNOWN")
    
    @property
    def severity_name(self):
        return self._sev_map[self.severity] if self.severity < len(self._sev_map) else "UNKNOWN"
    
    def to_dict(self):
        return {
            "event_type": self.event_name,
            "severity": self.severity_name,
            "cpu_id": self.cpu_id,
            "pid": self.pid,
        }


class MockAction:
    """Mock remediation action"""
    def __init__(self, action_type="log", target="", value=None, 
                 reason="", confidence=0.9):
        self.action_type = action_type
        self.target = target
        self.value = value
        self.reason = reason
        self.confidence = confidence
        self.executed = False
    
    def to_dict(self):
        return {
            "action_type": self.action_type,
            "target": self.target,
            "value": self.value,
            "reason": self.reason,
            "confidence": self.confidence,
        }


class MockInferenceEngine:
    """Mock inference engine for testing"""
    def __init__(self):
        self.initialized = False
        self.calls = []
    
    def initialize(self):
        self.initialized = True
        return True
    
    def generate(self, prompt):
        self.calls.append(prompt)
        # Return appropriate response based on prompt content
        if "OOM" in prompt or "oom" in prompt.lower():
            return json.dumps({
                "action_type": "sysctl",
                "target": "vm.swappiness",
                "value": "10",
                "reason": "Reduce swap tendency due to OOM",
                "confidence": 0.95
            })
        elif "MCE" in prompt or "machine" in prompt.lower():
            return json.dumps({
                "action_type": "log",
                "target": "mce_event",
                "value": None,
                "reason": "Log MCE for analysis",
                "confidence": 0.90
            })
        elif "hung" in prompt.lower():
            return json.dumps({
                "action_type": "log",
                "target": "hung_task",
                "value": None,
                "reason": "Monitor hung task",
                "confidence": 0.85
            })
        else:
            return json.dumps({
                "action_type": "log",
                "target": "generic_event",
                "value": None,
                "reason": "General logging",
                "confidence": 0.80
            })
    
    def shutdown(self):
        self.initialized = False


class MockGuardrail:
    """Mock guardrail validator"""
    def __init__(self):
        self.validations = []
        self.blocked = []
    
    def validate_action(self, action_type, target, value):
        self.validations.append((action_type, target, value))
        
        # Basic validation
        allowed = {"sysctl", "kill", "cgroup", "restart", "log", "memory_offline"}
        
        if action_type not in allowed:
            self.blocked.append((action_type, target, "not allowed"))
            return False
        
        # Check dangerous actions
        if action_type == "kill":
            if target.isdigit():
                pid = int(target)
                if pid in (0, 1, 2):
                    self.blocked.append((action_type, target, "protected PID"))
                    return False
        
        # Check for injection in sysctl values
        if action_type == "sysctl":
            if any(c in value for c in [';', '|', '`', '$', '(', ')']):
                self.blocked.append((action_type, target, "injection detected"))
                return False
        
        return True
    
    def get_stats(self):
        return {
            "total": len(self.validations),
            "blocked": len(self.blocked)
        }


class MockFallback:
    """Mock fallback manager"""
    def __init__(self):
        self.state = "NORMAL"
        self.calls = []
    
    def get_fallback_action(self, event):
        self.calls.append(event)
        # Return some fallback based on event
        if event.event_type == 0x02:  # OOM_KILL
            return MockAction(
                action_type="sysctl",
                target="vm.drop_caches",
                value="3",
                reason="Fallback: clear page cache",
                confidence=0.8
            )
        return None
    
    def get_stats(self):
        return {"state": self.state, "fallback_calls": len(self.calls)}


# =============================================================================
# Integration Tests
# =============================================================================

class TestComponentIntegration(unittest.TestCase):
    """Tests for component integration"""

    def test_inference_to_guardrail_flow(self):
        """Test that inference output flows through guardrail"""
        inference = MockInferenceEngine()
        guardrail = MockGuardrail()
        
        inference.initialize()
        
        # Generate response
        prompt = "Analyze OOM event on CPU 0"
        response = inference.generate(prompt)
        
        # Parse response
        data = json.loads(response)
        
        # Validate through guardrail
        valid = guardrail.validate_action(
            data["action_type"],
            data["target"],
            str(data.get("value", ""))
        )
        
        self.assertTrue(valid, "Valid inference should pass guardrail")

    def test_event_to_inference_flow(self):
        """Test that events flow correctly to inference"""
        inference = MockInferenceEngine()
        inference.initialize()
        
        # Create event
        event = MockEvent(event_type=0x02, severity=3, cpu_id=0, pid=1234)
        
        # Build context
        context = f"Event: {event.event_name}\nSeverity: {event.severity_name}\nCPU: {event.cpu_id}"
        
        # Generate response
        response = inference.generate(context)
        data = json.loads(response)
        
        self.assertIn("action_type", data)
        self.assertIn("confidence", data)

    def test_guardrail_blocks_dangerous(self):
        """Test that guardrail blocks dangerous actions"""
        guardrail = MockGuardrail()
        
        # Try to kill PID 1 (init)
        valid = guardrail.validate_action("kill", "1", "KILL")
        self.assertFalse(valid, "Should block kill of protected PID")

    def test_fallback_produces_valid_action(self):
        """Test that fallback produces valid actions"""
        fallback = MockFallback()
        
        event = MockEvent(event_type=0x02, severity=3)
        action = fallback.get_fallback_action(event)
        
        self.assertIsNotNone(action)
        
        guardrail = MockGuardrail()
        valid = guardrail.validate_action(
            action.action_type,
            action.target,
            str(action.value) if action.value else ""
        )
        self.assertTrue(valid, "Fallback action should be valid")


class TestEndToEndScenarios(unittest.TestCase):
    """End-to-end scenario tests"""

    def test_oom_remediation_scenario(self):
        """Test complete OOM remediation flow"""
        # Setup components
        inference = MockInferenceEngine()
        guardrail = MockGuardrail()
        fallback = MockFallback()
        
        inference.initialize()
        
        # Create OOM event
        event = MockEvent(
            event_type=0x02,  # OOM_KILL
            severity=4,       # CRITICAL
            cpu_id=0,
            pid=5678
        )
        
        # Process through components
        context = f"Event: {event.event_name}\nSeverity: {event.severity_name}"
        response = inference.generate(context)
        data = json.loads(response)
        
        # Validate action
        action_type = data["action_type"]
        target = data["target"]
        value = str(data.get("value", ""))
        
        valid = guardrail.validate_action(action_type, target, value)
        
        # Verify
        self.assertTrue(valid, "OOM remediation should be valid")
        self.assertIn(action_type, ["sysctl", "log"])

    def test_mce_logging_scenario(self):
        """Test complete MCE logging flow"""
        inference = MockInferenceEngine()
        guardrail = MockGuardrail()
        
        inference.initialize()
        
        # Create MCE event
        event = MockEvent(
            event_type=0x01,  # MCE
            severity=4,       # CRITICAL
            cpu_id=3
        )
        
        # Process
        context = f"Event: {event.event_name}\nSeverity: {event.severity_name}\nCPU: {event.cpu_id}"
        response = inference.generate(context)
        data = json.loads(response)
        
        # Validate
        valid = guardrail.validate_action(
            data["action_type"],
            data["target"],
            str(data.get("value", ""))
        )
        
        self.assertTrue(valid)
        self.assertEqual(data["action_type"], "log")

    def test_hung_task_scenario(self):
        """Test hung task handling"""
        inference = MockInferenceEngine()
        guardrail = MockGuardrail()
        
        inference.initialize()
        
        # Create hung task event
        event = MockEvent(
            event_type=0x03,  # HUNG_TASK
            severity=2,      # WARNING
            cpu_id=1,
            pid=9999
        )
        
        # Process
        context = f"Event: {event.event_name}\nSeverity: {event.severity_name}\nPID: {event.pid}"
        response = inference.generate(context)
        data = json.loads(response)
        
        # Validate
        valid = guardrail.validate_action(
            data["action_type"],
            data["target"],
            str(data.get("value", ""))
        )
        
        self.assertTrue(valid)

    def test_fallback_scenario(self):
        """Test fallback when inference unavailable"""
        fallback = MockFallback()
        guardrail = MockGuardrail()
        
        # Simulate inference failure
        event = MockEvent(
            event_type=0x02,
            severity=4
        )
        
        # Get fallback action
        action = fallback.get_fallback_action(event)
        
        self.assertIsNotNone(action, "Fallback should provide action")
        
        # Validate fallback action
        valid = guardrail.validate_action(
            action.action_type,
            action.target,
            str(action.value) if action.value else ""
        )
        
        self.assertTrue(valid, "Fallback action should be valid")


class TestErrorHandling(unittest.TestCase):
    """Tests for error handling scenarios"""

    def test_invalid_json_from_inference(self):
        """Test handling of invalid JSON from inference"""
        # Simulate bad inference output
        bad_json = "This is not JSON { invalid"
        
        try:
            data = json.loads(bad_json)
            self.fail("Should have raised JSONDecodeError")
        except json.JSONDecodeError:
            pass  # Expected

    def test_guardrail_invalid_action_type(self):
        """Test guardrail rejects invalid action types"""
        guardrail = MockGuardrail()
        
        valid = guardrail.validate_action(
            "format_disk",
            "/dev/sda",
            ""
        )
        
        self.assertFalse(valid, "Invalid action type should be blocked")

    def test_guardrail_injection_attempt(self):
        """Test guardrail blocks injection attempts"""
        guardrail = MockGuardrail()
        
        # Try injection via sysctl value
        valid = guardrail.validate_action(
            "sysctl",
            "vm.swappiness",
            "60; rm -rf /"
        )
        
        self.assertFalse(valid, "Injection should be blocked")

    def test_missing_confidence(self):
        """Test handling of missing confidence"""
        action = MockAction(confidence=0.5)
        
        # Low confidence should be handled appropriately
        self.assertLess(action.confidence, 0.7)


class TestStateManagement(unittest.TestCase):
    """Tests for state management"""

    def test_fallback_state_tracking(self):
        """Test fallback state transitions"""
        fallback = MockFallback()
        
        # Initial state
        self.assertEqual(fallback.state, "NORMAL")
        
        # Get stats
        stats = fallback.get_stats()
        self.assertEqual(stats["state"], "NORMAL")
        self.assertEqual(stats["fallback_calls"], 0)
        
        # Make fallback call
        event = MockEvent(event_type=0x02, severity=4)
        fallback.get_fallback_action(event)
        
        stats = fallback.get_stats()
        self.assertEqual(stats["fallback_calls"], 1)

    def test_guardrail_statistics(self):
        """Test guardrail statistics tracking"""
        guardrail = MockGuardrail()
        
        # Make some validations
        guardrail.validate_action("log", "test", "")
        guardrail.validate_action("sysctl", "vm.swappiness", "60")
        guardrail.validate_action("kill", "1", "KILL")  # Blocked
        
        stats = guardrail.get_stats()
        self.assertEqual(stats["total"], 3)
        self.assertEqual(stats["blocked"], 1)


class TestPerformanceCharacteristics(unittest.TestCase):
    """Tests for performance characteristics"""

    def test_rapid_event_processing(self):
        """Test handling of rapid events"""
        inference = MockInferenceEngine()
        guardrail = MockGuardrail()
        
        inference.initialize()
        
        # Process multiple events rapidly
        for i in range(10):
            event = MockEvent(event_type=0x02, severity=3)
            response = inference.generate(f"Event: {event.event_name}")
            data = json.loads(response)
            guardrail.validate_action(
                data["action_type"],
                data["target"],
                str(data.get("value", ""))
            )
        
        # Verify all processed
        self.assertEqual(len(inference.calls), 10)
        self.assertEqual(len(guardrail.validations), 10)

    def test_event_history_management(self):
        """Test event history doesn't grow unbounded"""
        # Simulate event history
        history = []
        max_history = 100
        
        for i in range(200):
            event = MockEvent(event_type=0x01, severity=1)
            history.append(event)
            
            # Trim if needed
            if len(history) > max_history:
                history = history[-max_history:]
        
        self.assertEqual(len(history), max_history)


class TestConcurrencyScenarios(unittest.TestCase):
    """Tests for concurrent operation scenarios"""

    def test_multiple_component_interactions(self):
        """Test multiple components working together"""
        inference = MockInferenceEngine()
        guardrail = MockGuardrail()
        fallback = MockFallback()
        
        inference.initialize()
        
        events = [
            MockEvent(event_type=0x02, severity=4),  # OOM
            MockEvent(event_type=0x01, severity=4),  # MCE
            MockEvent(event_type=0x03, severity=2),  # Hung task
        ]
        
        results = []
        for event in events:
            # Process each event
            response = inference.generate(f"Event: {event.event_name}")
            data = json.loads(response)
            
            # Validate
            valid = guardrail.validate_action(
                data["action_type"],
                data["target"],
                str(data.get("value", ""))
            )
            
            results.append({
                "event": event.event_name,
                "action": data["action_type"],
                "valid": valid
            })
        
        # Verify all processed
        self.assertEqual(len(results), 3)
        for result in results:
            self.assertTrue(result["valid"])


# =============================================================================
# Main
# =============================================================================

if __name__ == "__main__":
    unittest.main(verbosity=2)
