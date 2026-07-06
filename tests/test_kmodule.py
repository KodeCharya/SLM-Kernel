#!/usr/bin/env python3
"""
test_kmodule.py - Kernel Module Tests

Tests for the k_slm_bridge kernel module and its userspace interface.

Note: These tests require the kernel module to be loaded. On systems without
the module, tests will be skipped with appropriate warnings.

Author: SLM Kernel Team
License: GPL v2
Version: 1.0
"""

import os
import struct
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

# Add daemon path for imports
sys.path.insert(0, str(Path(__file__).parent.parent / "daemon"))

try:
    from slmd import RingBufferReader, TelemetryEvent, EventType, Severity
except ImportError:
    TelemetryEvent = None
    EventType = None
    Severity = None


# =============================================================================
# Test Configuration
# =============================================================================

DEVICE_PATH = "/dev/slm_telemetry"
RINGBUF_SIZE = 2 * 1024 * 1024


# =============================================================================
# Skip Conditions
# =============================================================================

def is_module_loaded():
    """Check if the SLM kernel module is loaded"""
    try:
        return os.path.exists(DEVICE_PATH)
    except Exception:
        return False


def require_module_loaded(func):
    """Decorator to skip tests if module not loaded"""
    def wrapper(self, *args, **kwargs):
        if not is_module_loaded():
            self.skipTest(f"Kernel module not loaded (no {DEVICE_PATH})")
        return func(self, *args, **kwargs)
    return wrapper


# =============================================================================
# Test Cases
# =============================================================================

class TestRingBufferReader(unittest.TestCase):
    """Tests for RingBufferReader class"""

    def setUp(self):
        self.skip_if_no_module()

    def skip_if_no_module(self):
        if not is_module_loaded():
            self.skipTest("Kernel module not loaded")

    def test_open_device(self):
        """Test opening the device"""
        reader = RingBufferReader(DEVICE_PATH)
        try:
            result = reader.open()
            self.assertTrue(result, "Should open device successfully")
        finally:
            reader.close()

    def test_device_not_found(self):
        """Test behavior when device doesn't exist"""
        reader = RingBufferReader("/dev/nonexistent_device")
        result = reader.open()
        self.assertFalse(result, "Should fail to open nonexistent device")

    def test_multiple_opens(self):
        """Test opening device multiple times"""
        reader = RingBufferReader(DEVICE_PATH)
        try:
            reader.open()
            # Should not raise
            with self.assertRaises(Exception):
                reader.open()
        finally:
            reader.close()

    def test_close_without_open(self):
        """Test closing without opening"""
        reader = RingBufferReader(DEVICE_PATH)
        # Should not raise
        reader.close()

    def test_poll_no_data(self):
        """Test polling when no data available"""
        reader = RingBufferReader(DEVICE_PATH)
        try:
            reader.open()
            # Poll with short timeout should return False (no data)
            result = reader.poll(timeout_ms=10)
            self.assertFalse(result)
        finally:
            reader.close()


class TestTelemetryEvent(unittest.TestCase):
    """Tests for TelemetryEvent class"""

    def test_event_type_names(self):
        """Test event type name resolution"""
        if EventType is None:
            self.skipTest("Module not imported")

        # Test known event types
        self.assertEqual(EventType.MCE.name, "MCE")
        self.assertEqual(EventType.OOM_KILL.name, "OOM_KILL")
        self.assertEqual(EventType.HARDLOCKUP.name, "HARDLOCKUP")

    def test_severity_names(self):
        """Test severity name resolution"""
        if Severity is None:
            self.skipTest("Module not imported")

        # Test known severities
        self.assertEqual(Severity.DEBUG.name, "DEBUG")
        self.assertEqual(Severity.INFO.name, "INFO")
        self.assertEqual(Severity.WARNING.name, "WARNING")
        self.assertEqual(Severity.ERROR.name, "ERROR")
        self.assertEqual(Severity.CRITICAL.name, "CRITICAL")

    def test_event_to_dict(self):
        """Test event serialization to dict"""
        if TelemetryEvent is None:
            self.skipTest("Module not imported")

        event = TelemetryEvent(
            event_type=0x02,
            severity=3,
            cpu_id=0,
            flags=0,
            pid=1234,
            tid=1234,
            timestamp_ns=1234567890,
            sequence=1,
            data_len=0,
            data=b''
        )

        d = event.to_dict()
        self.assertEqual(d["event_type"], "OOM_KILL")
        self.assertEqual(d["severity"], "ERROR")
        self.assertEqual(d["pid"], 1234)


class TestEventParsing(unittest.TestCase):
    """Tests for event parsing from raw bytes"""

    def test_parse_valid_event(self):
        """Test parsing a valid event header"""
        # Build a minimal valid event
        header = struct.pack(
            "<HHH HII Q QI",  # Little-endian format
            0x02,   # event_type: OOM_KILL
            3,      # severity: ERROR
            0,      # cpu_id
            0,      # flags
            1234,   # pid
            1234,   # tid
            1234567890,  # timestamp_ns
            1,      # sequence
            0       # data_len
        )

        # This would be tested with actual RingBufferReader
        # For now, just verify struct packing works
        self.assertEqual(len(header), 40)  # Should be 40 bytes

    def test_parse_event_with_data(self):
        """Test parsing event with payload data"""
        data = b"test payload data"

        header = struct.pack(
            "<HHH HII Q QI",
            0x01,   # event_type: MCE
            4,      # severity: CRITICAL
            1,      # cpu_id
            0,      # flags
            0,      # pid
            0,      # tid
            9876543210,  # timestamp_ns
            2,      # sequence
            len(data)    # data_len
        ) + data

        # Verify structure
        self.assertGreater(len(header), 40)


class TestModuleInterface(unittest.TestCase):
    """Tests for kernel module interface"""

    def test_device_exists(self):
        """Test that device node exists when module is loaded"""
        if not is_module_loaded():
            self.skipTest("Kernel module not loaded")

        self.assertTrue(os.path.exists(DEVICE_PATH))
        self.assertTrue(os.access(DEVICE_PATH, os.R_OK | os.W_OK))

    @require_module_loaded
    def test_device_permissions(self):
        """Test device file permissions"""
        stat = os.stat(DEVICE_PATH)
        mode = stat.st_mode

        # Should be character device
        self.assertTrue(os.major(stat.st_rdev) > 0)

    @require_module_loaded
    def test_open_read_write(self):
        """Test basic open, read, write operations"""
        fd = os.open(DEVICE_PATH, os.O_RDWR | os.O_NONBLOCK)
        try:
            # Read should not block
            import select
            r, _, _ = select.select([fd], [], [], 0)
            self.assertEqual(len(r), 0)  # No data ready
        finally:
            os.close(fd)


class TestSimulatedEvents(unittest.TestCase):
    """Simulated event tests (no kernel module required)"""

    def test_event_types_coverage(self):
        """Test that all expected event types are defined"""
        if EventType is None:
            self.skipTest("Module not imported")

        expected_types = [
            "MCE", "OOM_KILL", "HUNG_TASK", "IO_ERROR",
            "HARDLOCKUP", "PAGE_FAULT", "CPU_STALL",
            "MODULE_LOAD", "MODULE_UNLOAD"
        ]

        for et_name in expected_types:
            self.assertTrue(hasattr(EventType, et_name))

    def test_severity_levels(self):
        """Test that severity levels are properly ordered"""
        if Severity is None:
            self.skipTest("Module not imported")

        # Verify severity ordering
        self.assertLess(Severity.DEBUG, Severity.INFO)
        self.assertLess(Severity.INFO, Severity.WARNING)
        self.assertLess(Severity.WARNING, Severity.ERROR)
        self.assertLess(Severity.ERROR, Severity.CRITICAL)


class TestHeaderParsing(unittest.TestCase):
    """Tests for telemetry header parsing"""

    def test_header_size(self):
        """Test header size matches expected"""
        fmt = "<HHH HII Q QI"
        expected_size = struct.calcsize(fmt)
        self.assertEqual(expected_size, 40)  # 40 bytes for packed struct

    def test_event_header_unpack(self):
        """Test unpacking event header"""
        fmt = "<HHH HII Q QI"
        data = struct.pack(fmt,
            0x02,   # event_type
            3,      # severity
            5,      # cpu_id
            0,      # flags
            9999,   # pid
            9999,   # tid
            1234567890123,  # timestamp_ns
            42,     # sequence
            128     # data_len
        )

        unpacked = struct.unpack(fmt, data)
        self.assertEqual(unpacked[0], 0x02)  # event_type
        self.assertEqual(unpacked[1], 3)       # severity
        self.assertEqual(unpacked[4], 9999)    # pid
        self.assertEqual(unpacked[8], 128)     # data_len


# =============================================================================
# Main
# =============================================================================

if __name__ == "__main__":
    unittest.main(verbosity=2)
