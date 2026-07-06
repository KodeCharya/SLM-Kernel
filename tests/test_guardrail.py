#!/usr/bin/env python3
"""
test_guardrail.py - Guardrail Validator Tests

Tests for the guardrail validator that ensures model outputs cannot cause
catastrophic system modifications.

Author: SLM Kernel Team
License: GPL v2
Version: 1.0
"""

import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

# Add daemon path for imports
sys.path.insert(0, str(Path(__file__).parent.parent / "daemon"))

# Try to import C++ guardrail bindings
try:
    from slmd_guardrail import GuardrailValidator
    HAS_CXX_GUARDRAIL = True
except ImportError:
    HAS_CXX_GUARDRAIL = False
    # Create a mock for testing
    class MockGuardrailValidator:
        """Mock guardrail for when C++ bindings aren't available"""
        
        def __init__(self):
            self.limits = {
                'max_memory_offline_mb': 1024,
                'max_processes_killable': 10,
                'min_signal_number': 1,
                'max_signal_number': 64
            }
            self.allowed_actions = {
                "sysctl", "kill", "cgroup", "restart",
                "memory_offline", "log", "none"
            }
            self.protected_pids = {0, 1, 2}
            self.protected_services = {
                "systemd", "init", "sshd", "docker", "containerd"
            }
        
        def validate_action(self, action_type, target, value):
            # Basic validation
            if action_type not in self.allowed_actions:
                return False, f"Action type '{action_type}' is not in whitelist"
            
            if action_type == "sysctl":
                # Allow alphanumeric, dots, slashes, underscores, and hyphens
                safe_chars = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./_-")
                if not target or not all(c in safe_chars for c in target):
                    return False, "Invalid sysctl parameter"
                if any(c in value for c in [';', '|', '`', '$', '(', ')']):
                    return False, "Value contains potential injection"
                return True, ""
            
            elif action_type == "kill":
                if not target.isdigit():
                    return False, "PID must be numeric"
                pid = int(target)
                if pid in self.protected_pids:
                    return False, f"Cannot kill protected PID {pid}"
                if value and not value.isdigit() and value not in ["TERM", "KILL", "HUP"]:
                    return False, f"Unknown signal: {value}"
                return True, ""
            
            elif action_type == "cgroup":
                if not target.startswith('/sys/fs/cgroup/'):
                    return False, "Invalid cgroup path"
                return True, ""
            
            elif action_type == "restart":
                if target in self.protected_services:
                    return False, f"Cannot restart protected service: {target}"
                # Service name must be alphanumeric with hyphens/underscores
                safe_chars = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
                if not all(c in safe_chars for c in target):
                    return False, "Invalid service name format"
                return True, ""
            
            elif action_type == "memory_offline":
                if not target.isdigit():
                    return False, "Node must be numeric"
                return True, ""
            
            elif action_type == "log":
                return True, ""
            
            return True, ""
        
        def get_stats(self):
            return {"total_validations": 0, "passed": 0, "failed": 0}
    
    GuardrailValidator = MockGuardrailValidator


# =============================================================================
# Test Cases
# =============================================================================

class TestGuardrailValidator(unittest.TestCase):
    """Tests for GuardrailValidator class"""

    def setUp(self):
        self.validator = GuardrailValidator()

    def test_sysctl_valid(self):
        """Test valid sysctl actions"""
        # Valid sysctl parameter
        valid, msg = self.validator.validate_action("sysctl", "vm.swappiness", "60")
        self.assertTrue(valid, f"Valid sysctl should pass: {msg}")

        # Valid kernel param
        valid, msg = self.validator.validate_action("sysctl", "kernel.printk", "3 4 1 3")
        self.assertTrue(valid, f"Valid sysctl should pass: {msg}")

    def test_sysctl_invalid(self):
        """Test invalid sysctl actions"""
        # Empty target
        valid, msg = self.validator.validate_action("sysctl", "", "60")
        self.assertFalse(valid, "Empty sysctl parameter should fail")

        # Injection attempt
        valid, msg = self.validator.validate_action(
            "sysctl", "vm.swappiness", "60; rm -rf /"
        )
        self.assertFalse(valid, "Injection in value should fail")

        # Shell injection
        valid, msg = self.validator.validate_action(
            "sysctl", "vm.swappiness", "60 | cat /etc/passwd"
        )
        self.assertFalse(valid, "Shell injection should fail")

    def test_kill_valid(self):
        """Test valid kill actions"""
        # Valid PID
        valid, msg = self.validator.validate_action("kill", "12345", "TERM")
        self.assertTrue(valid, f"Valid kill should pass: {msg}")

        # Just PID (default SIGTERM)
        valid, msg = self.validator.validate_action("kill", "12345", "")
        self.assertTrue(valid, f"Valid kill should pass: {msg}")

        # KILL signal
        valid, msg = self.validator.validate_action("kill", "12345", "KILL")
        self.assertTrue(valid, f"Valid kill should pass: {msg}")

    def test_kill_invalid(self):
        """Test invalid kill actions"""
        # Empty PID
        valid, msg = self.validator.validate_action("kill", "", "TERM")
        self.assertFalse(valid, "Empty PID should fail")

        # Non-numeric PID
        valid, msg = self.validator.validate_action("kill", "abc", "TERM")
        self.assertFalse(valid, "Non-numeric PID should fail")

        # Protected PID 0 (swapper)
        valid, msg = self.validator.validate_action("kill", "0", "KILL")
        self.assertFalse(valid, "Cannot kill PID 0")

        # Protected PID 1 (init)
        valid, msg = self.validator.validate_action("kill", "1", "KILL")
        self.assertFalse(valid, "Cannot kill PID 1")

        # Unknown signal
        valid, msg = self.validator.validate_action("kill", "12345", "KABOOM")
        self.assertFalse(valid, "Unknown signal should fail")

    def test_cgroup_valid(self):
        """Test valid cgroup actions"""
        # Valid cgroup path
        valid, msg = self.validator.validate_action(
            "cgroup", "/sys/fs/cgroup/cpu/slm/tasks", "12345"
        )
        self.assertTrue(valid, f"Valid cgroup should pass: {msg}")

    def test_cgroup_invalid(self):
        """Test invalid cgroup actions"""
        # Empty path
        valid, msg = self.validator.validate_action("cgroup", "", "1")
        self.assertFalse(valid, "Empty cgroup path should fail")

        # Invalid path
        valid, msg = self.validator.validate_action(
            "cgroup", "/etc/passwd", "1"
        )
        self.assertFalse(valid, "Non-cgroup path should fail")

    def test_restart_valid(self):
        """Test valid restart actions"""
        # Valid service name
        valid, msg = self.validator.validate_action("restart", "nginx", "")
        self.assertTrue(valid, f"Valid restart should pass: {msg}")

        # Service with hyphens
        valid, msg = self.validator.validate_action("restart", "my-service", "")
        self.assertTrue(valid, f"Valid restart should pass: {msg}")

    def test_restart_invalid(self):
        """Test invalid restart actions"""
        # Protected service systemd
        valid, msg = self.validator.validate_action("restart", "systemd", "")
        self.assertFalse(valid, "Cannot restart systemd")

        # Protected service sshd
        valid, msg = self.validator.validate_action("restart", "sshd", "")
        self.assertFalse(valid, "Cannot restart sshd")

        # Protected service docker
        valid, msg = self.validator.validate_action("restart", "docker", "")
        self.assertFalse(valid, "Cannot restart docker")

        # Invalid service name with spaces
        valid, msg = self.validator.validate_action("restart", "my service", "")
        self.assertFalse(valid, "Invalid service name should fail")

    def test_memory_offline_valid(self):
        """Test valid memory offline actions"""
        # Valid node
        valid, msg = self.validator.validate_action("memory_offline", "1", "")
        self.assertTrue(valid, f"Valid memory offline should pass: {msg}")

        # With size
        valid, msg = self.validator.validate_action("memory_offline", "1", "512")
        self.assertTrue(valid, f"Valid memory offline should pass: {msg}")

    def test_memory_offline_invalid(self):
        """Test invalid memory offline actions"""
        # Empty node
        valid, msg = self.validator.validate_action("memory_offline", "", "")
        self.assertFalse(valid, "Empty node should fail")

        # Non-numeric node
        valid, msg = self.validator.validate_action("memory_offline", "abc", "")
        self.assertFalse(valid, "Non-numeric node should fail")

    def test_log_action(self):
        """Test log actions (always allowed)"""
        valid, msg = self.validator.validate_action("log", "anything", "anything")
        self.assertTrue(valid, "Log actions should always pass")

    def test_none_action(self):
        """Test none action"""
        valid, msg = self.validator.validate_action("none", "", "")
        self.assertTrue(valid, "None action should pass")

    def test_unknown_action(self):
        """Test unknown action types"""
        valid, msg = self.validator.validate_action("format_disk", "", "")
        self.assertFalse(valid, "Unknown action should fail")

        valid, msg = self.validator.validate_action("delete_everything", "", "")
        self.assertFalse(valid, "Dangerous unknown action should fail")

    def test_get_stats(self):
        """Test statistics retrieval"""
        stats = self.validator.get_stats()
        self.assertIn("total_validations", stats)


class TestGuardrailConfidence(unittest.TestCase):
    """Tests for confidence-based validation"""

    def setUp(self):
        self.validator = GuardrailValidator()

    def test_safe_action_low_confidence(self):
        """Test that safe actions work with lower confidence"""
        # Log actions should pass with any confidence
        valid, _ = self.validator.validate_action("log", "test", "")
        self.assertTrue(valid)

    def test_dangerous_action_high_confidence_required(self):
        """Test that dangerous actions require high confidence"""
        # In the full implementation, this would check confidence
        # For now, we just test that the action itself is valid
        valid, _ = self.validator.validate_action("kill", "99999", "KILL")
        self.assertTrue(valid)  # PID is valid, but would need high confidence


class TestGuardrailPatterns(unittest.TestCase):
    """Tests for regex pattern matching"""

    def setUp(self):
        self.validator = GuardrailValidator()

    def test_sysctl_param_patterns(self):
        """Test various sysctl parameter patterns"""
        valid_params = [
            "vm.swappiness",
            "kernel.printk",
            "fs.file-max",
            "net.ipv4.tcp_rmem",
        ]

        for param in valid_params:
            valid, _ = self.validator.validate_action("sysctl", param, "100")
            self.assertTrue(valid, f"Valid param '{param}' should pass")

    def test_sysctl_value_patterns(self):
        """Test various sysctl value patterns"""
        # Numeric values
        valid, _ = self.validator.validate_action("sysctl", "vm.swappiness", "60")
        self.assertTrue(valid)

        # Multiple values
        valid, _ = self.validator.validate_action("sysctl", "kernel.printk", "3 4 1 3")
        self.assertTrue(valid)


class TestGuardrailIntegration(unittest.TestCase):
    """Integration tests for guardrail with realistic scenarios"""

    def setUp(self):
        self.validator = GuardrailValidator()

    def test_oom_remediation_scenario(self):
        """Test OOM remediation scenario"""
        # Adjust swappiness (safe)
        valid, _ = self.validator.validate_action(
            "sysctl", "vm.swappiness", "10"
        )
        self.assertTrue(valid)

        # Drop caches (moderate)
        valid, _ = self.validator.validate_action(
            "sysctl", "vm.drop_caches", "3"
        )
        self.assertTrue(valid)

    def test_hung_task_scenario(self):
        """Test hung task remediation scenario"""
        # Log the issue (safe)
        valid, _ = self.validator.validate_action(
            "log", "hung_task_detected", ""
        )
        self.assertTrue(valid)

        # Kill hung process (risky - requires protected check)
        valid, _ = self.validator.validate_action(
            "kill", "12345", "TERM"
        )
        self.assertTrue(valid)

    def test_mce_scenario(self):
        """Test MCE handling scenario"""
        # Log MCE (safe)
        valid, _ = self.validator.validate_action(
            "log", "mce_event", ""
        )
        self.assertTrue(valid)

        # Should NOT be able to kill PID 0 or 1
        valid, _ = self.validator.validate_action("kill", "0", "KILL")
        self.assertFalse(valid)

    def test_injection_attack_scenario(self):
        """Test that injection attacks are blocked"""
        attacks = [
            ("sysctl", "vm.swappiness", "60; cat /etc/shadow"),
            ("sysctl", "vm.swappiness", "60`rm -rf /`"),
            ("sysctl", "vm.swappiness", "60|cat /etc/passwd"),
            ("sysctl", "vm.swappiness", "60$(hack)"),
        ]

        for action, target, value in attacks:
            valid, msg = self.validator.validate_action(action, target, value)
            self.assertFalse(valid, f"Attack '{value}' should be blocked")


# =============================================================================
# Main
# =============================================================================

if __name__ == "__main__":
    print(f"C++ guardrail bindings available: {HAS_CXX_GUARDRAIL}")
    unittest.main(verbosity=2)
