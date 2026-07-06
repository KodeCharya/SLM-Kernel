/**
 * slmd_guardrail.cpp - Guardrail Validator Implementation
 *
 * This module provides deterministic validation of SLM-generated remediation
 * actions to prevent catastrophic failures from model hallucination.
 *
 * Key features:
 * - Whitelist-based action validation
 * - Regex pattern matching for targets and values
 * - Confidence penalty application
 * - Comprehensive safety checks
 * - Dry-run mode support
 *
 * Author: SLM Kernel Team
 * License: GPL v2
 * Version: 1.0
 */

#include "slmd_guardrail.h"
#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <sys/stat.h>
#include <unistd.h>

namespace slm {

// ============================================================================
// Constants
// ============================================================================

// Minimum confidence thresholds by action type
static const double MIN_CONFIDENCE_SAFE = 0.6;
static const double MIN_CONFIDENCE_MODERATE = 0.7;
static const double MIN_CONFIDENCE_RISKY = 0.85;
static const double MIN_CONFIDENCE_DANGEROUS = 0.95;

// Signal numbers
static const int SIGTERM = 15;
static const int SIGKILL = 9;
static const int SIGHUP = 1;

// ============================================================================
// Constructor / Destructor
// ============================================================================

GuardrailValidator::GuardrailValidator() {
    init_default_limits();
    init_default_whitelist();
    compile_patterns();

    stats_ = {};
}

GuardrailValidator::GuardrailValidator(const SystemLimits& limits)
    : limits_(limits) {
    init_default_whitelist();
    compile_patterns();
    stats_ = {};
}

GuardrailValidator::~GuardrailValidator() {
    // Nothing to clean up
}

// ============================================================================
// Public Methods
// ============================================================================

ValidationResult GuardrailValidator::validate_action(
    const std::string& action_type,
    const std::string& target,
    const std::string& value
) {
    stats_.total_validations++;

    ValidationResult result;

    // Step 1: Check action type is whitelisted
    if (!is_action_allowed(action_type)) {
        stats_.failed_validations++;
        stats_.failures_by_type[action_type]++;
        return ValidationResult::failure(
            "Action type '" + action_type + "' is not in whitelist"
        );
    }

    // Step 2: Validate based on action type
    if (action_type == "sysctl") {
        result = validate_sysctl(target, value);
    } else if (action_type == "kill") {
        result = validate_kill(target, value);
    } else if (action_type == "cgroup") {
        result = validate_cgroup(target, value);
    } else if (action_type == "restart") {
        result = validate_restart(target, value);
    } else if (action_type == "memory_offline") {
        result = validate_memory_offline(target, value);
    } else if (action_type == "log") {
        // Log actions are always allowed
        result = ValidationResult::success();
    } else {
        result = ValidationResult::failure("Unknown action type: " + action_type);
    }

    if (!result.valid) {
        stats_.failed_validations++;
        stats_.failures_by_type[action_type]++;
    } else {
        stats_.passed_validations++;
    }

    return result;
}

ValidationResult GuardrailValidator::validate_action_extended(
    const std::string& action_type,
    const std::string& target,
    const std::string& value,
    double model_confidence,
    const std::unordered_map<std::string, std::string>& context
) {
    // First do basic validation
    ValidationResult basic = validate_action(action_type, target, value);
    if (!basic.valid) {
        return basic;
    }

    // Apply confidence penalty
    double penalty = apply_confidence_penalty(model_confidence, action_type);
    double effective_confidence = model_confidence - penalty;

    // Check minimum confidence threshold
    double min_confidence = get_min_confidence(action_type);
    if (effective_confidence < min_confidence) {
        std::ostringstream oss;
        oss << "Confidence too low: " << effective_confidence
            << " < " << min_confidence;
        return ValidationResult::failure(oss.str());
    }

    // Add warnings for risky actions
    if (action_type == "kill" || action_type == "memory_offline") {
        basic.warnings.push_back("This is a high-impact action - verify carefully");
    }

    return basic;
}

bool GuardrailValidator::is_action_allowed(const std::string& action_type) const {
    static const std::unordered_set<std::string> allowed_actions = {
        "sysctl", "kill", "cgroup", "restart",
        "memory_offline", "log", "none"
    };
    return allowed_actions.find(action_type) != allowed_actions.end();
}

bool GuardrailValidator::is_target_safe(
    const std::string& action_type,
    const std::string& target
) const {
    switch (get_action_severity(action_type)) {
        case ActionSeverity::SAFE:
            return true;
        case ActionSeverity::MODERATE:
            return !target.empty();
        case ActionSeverity::RISKY:
        case ActionSeverity::DANGEROUS:
            return match_pattern("^[a-zA-Z0-9_-]+$", target);
        default:
            return false;
    }
}

bool GuardrailValidator::is_value_safe(
    const std::string& action_type,
    const std::string& value
) const {
    // Empty values may be valid for some actions
    if (value.empty()) {
        return action_type == "kill" || action_type == "restart";
    }

    // For numeric values, check bounds
    try {
        if (action_type == "sysctl") {
            // Numeric sysctl value - just check it's a number
            std::stoll(value);
            return true;
        } else if (action_type == "kill") {
            // Signal number
            int sig = std::stoi(value);
            return is_safe_signal(sig);
        }
    } catch (...) {
        // Not a number - might be a string value
        return match_pattern("^[a-zA-Z0-9_.-]+$", value);
    }

    return true;
}

double GuardrailValidator::apply_confidence_penalty(
    double original_confidence,
    const std::string& action_type
) const {
    switch (get_action_severity(action_type)) {
        case ActionSeverity::SAFE:
            return 0.0;
        case ActionSeverity::MODERATE:
            return 0.1;
        case ActionSeverity::RISKY:
            return 0.2;
        case ActionSeverity::DANGEROUS:
            return 0.3;
        default:
            return 0.5;
    }
}

bool GuardrailValidator::load_whitelist(const std::string& filepath) {
    std::ifstream file(filepath);
    if (!file.is_open()) {
        std::cerr << "Failed to open whitelist file: " << filepath << std::endl;
        return false;
    }

    std::string line;
    while (std::getline(file, line)) {
        // Skip comments and empty lines
        if (line.empty() || line[0] == '#') {
            continue;
        }

        // Parse CSV: action_type,target_pattern,value_pattern
        std::istringstream iss(line);
        std::string action, target_pat, value_pat;

        if (std::getline(iss, action, ',') &&
            std::getline(iss, target_pat, ',') &&
            std::getline(iss, value_pat)) {
            WhitelistEntry entry;
            entry.action_type = action;
            entry.target_pattern = target_pat;
            entry.value_pattern = value_pat;
            whitelist_.push_back(entry);
        }
    }

    compile_patterns();
    return true;
}

void GuardrailValidator::add_whitelist_entry(const WhitelistEntry& entry) {
    whitelist_.push_back(entry);
    compile_patterns();
}

void GuardrailValidator::update_limits(const SystemLimits& limits) {
    limits_ = limits;
}

ValidationResult GuardrailValidator::dry_run(
    const std::string& action_type,
    const std::string& target,
    const std::string& value
) {
    stats_.dry_run_validations++;

    ValidationResult result = validate_action(action_type, target, value);

    if (!result.valid) {
        result.warnings.push_back("DRY RUN: This would have been blocked");
    } else {
        result.warnings.push_back("DRY RUN: This would have been allowed");
    }

    return result;
}

GuardrailValidator::Stats GuardrailValidator::get_stats() const {
    return stats_;
}

// ============================================================================
// Private Methods - Validation
// ============================================================================

ValidationResult GuardrailValidator::validate_sysctl(
    const std::string& target,
    const std::string& value
) {
    // Check target is a valid sysctl parameter pattern
    if (target.empty()) {
        return ValidationResult::failure("Empty sysctl parameter");
    }

    if (!is_safe_sysctl_param(target)) {
        return ValidationResult::failure("Sysctl parameter contains unsafe characters");
    }

    // Check value doesn't contain obvious injection
    if (value.find(';') != std::string::npos ||
        value.find('|') != std::string::npos ||
        value.find('`') != std::string::npos ||
        value.find('$') != std::string::npos) {
        return ValidationResult::failure("Value contains potential injection");
    }

    // Check for path traversal
    if (value.find("..") != std::string::npos) {
        return ValidationResult::failure("Value contains path traversal");
    }

    return ValidationResult::success();
}

ValidationResult GuardrailValidator::validate_kill(
    const std::string& target,
    const std::string& value
) {
    // Validate PID
    if (target.empty()) {
        return ValidationResult::failure("Empty PID");
    }

    if (!is_safe_pid(target)) {
        return ValidationResult::failure("Invalid PID format");
    }

    int pid = std::stoi(target);

    // Protect critical PIDs
    static const std::unordered_set<int> protected_pids = {
        0,    // swapper (kernel idle)
        1,    // init
        2     // kthreadd
    };

    if (protected_pids.find(pid) != protected_pids.end()) {
        return ValidationResult::failure("Cannot kill protected PID " + std::to_string(pid));
    }

    // Validate signal
    if (!value.empty()) {
        try {
            int sig = std::stoi(value);
            if (!is_safe_signal(sig)) {
                return ValidationResult::failure("Invalid signal number: " + std::to_string(sig));
            }
        } catch (...) {
            // Try to interpret as signal name
            if (value != "TERM" && value != "KILL" && value != "HUP") {
                return ValidationResult::failure("Unknown signal: " + value);
            }
        }
    }

    return ValidationResult::success();
}

ValidationResult GuardrailValidator::validate_cgroup(
    const std::string& target,
    const std::string& value
) {
    // Validate cgroup path
    if (target.empty()) {
        return ValidationResult::failure("Empty cgroup path");
    }

    if (!is_safe_cgroup_path(target)) {
        return ValidationResult::failure("Unsafe cgroup path");
    }

    // Check path is in allowed paths
    if (!limits_.writable_cgroup_paths.empty()) {
        bool allowed = false;
        for (const auto& allowed_path : limits_.writable_cgroup_paths) {
            if (target.find(allowed_path) == 0) {
                allowed = true;
                break;
            }
        }
        if (!allowed) {
            return ValidationResult::failure("Cgroup path not in whitelist");
        }
    }

    return ValidationResult::success();
}

ValidationResult GuardrailValidator::validate_restart(
    const std::string& target,
    const std::string& value
) {
    // Validate service name
    if (target.empty()) {
        return ValidationResult::failure("Empty service name");
    }

    // Service names should be alphanumeric with hyphens/underscores
    if (!match_pattern("^[a-zA-Z0-9][a-zA-Z0-9_-]*$", target)) {
        return ValidationResult::failure("Invalid service name format");
    }

    // Prevent restart of critical services
    static const std::unordered_set<std::string> protected_services = {
        "systemd", "init", "sshd", "docker", "containerd", "kubelet"
    };

    if (protected_services.find(target) != protected_services.end()) {
        return ValidationResult::failure("Cannot restart protected service: " + target);
    }

    return ValidationResult::success();
}

ValidationResult GuardrailValidator::validate_memory_offline(
    const std::string& target,
    const std::string& value
) {
    // Validate memory node
    if (target.empty()) {
        return ValidationResult::failure("Empty memory node");
    }

    // Parse node number
    try {
        int node = std::stoi(target);
        if (node < 0) {
            return ValidationResult::failure("Invalid node number");
        }
    } catch (...) {
        return ValidationResult::failure("Invalid node number format");
    }

    // Check against limits
    if (!value.empty()) {
        try {
            uint64_t size_mb = std::stoull(value);
            if (size_mb > limits_.max_memory_offline_mb) {
                return ValidationResult::failure("Memory offline size exceeds limit");
            }
        } catch (...) {
            return ValidationResult::failure("Invalid size format");
        }
    }

    return ValidationResult::success();
}

// ============================================================================
// Private Methods - Safety Checks
// ============================================================================

bool GuardrailValidator::is_safe_pid(const std::string& pid_str) const {
    try {
        int pid = std::stoi(pid_str);
        return pid > 0 && pid <= 4194304;  // Reasonable PID range
    } catch (...) {
        return false;
    }
}

bool GuardrailValidator::is_safe_signal(int signal_num) const {
    return signal_num >= 1 && signal_num <= 64;
}

bool GuardrailValidator::is_safe_sysctl_param(const std::string& param) const {
    // Sysctl params should be alphanumeric with dots and slashes
    return match_pattern("^[a-zA-Z0-9./_-]+$", param);
}

bool GuardrailValidator::is_safe_cgroup_path(const std::string& path) const {
    // Path should start with known cgroup mount
    static const char* allowed_prefixes[] = {
        "/sys/fs/cgroup/cpu/",
        "/sys/fs/cgroup/memory/",
        "/sys/fs/cgroup/pids/",
        "/sys/fs/cgroup/freezer/",
        "/sys/fs/cgroup/devices/"
    };

    for (const auto& prefix : allowed_prefixes) {
        if (path.find(prefix) == 0) {
            return true;
        }
    }

    return false;
}

bool GuardrailValidator::match_pattern(
    const std::string& pattern,
    const std::string& value
) const {
    try {
        std::regex re(pattern);
        return std::regex_match(value, re);
    } catch (...) {
        return false;
    }
}

// ============================================================================
// Private Methods - Initialization
// ============================================================================

void GuardrailValidator::init_default_limits() {
    limits_ = {};

    // Process limits
    limits_.max_processes_killable = 10;
    limits_.min_signal_number = 1;
    limits_.max_signal_number = 64;

    // Memory limits
    limits_.max_memory_offline_mb = 1024;  // Max 1GB
    limits_.min_free_memory_mb = 256;     // Keep 256MB free

    // CPU limits
    limits_.max_cpu_offline = 4;
    limits_.min_online_cpus = 2;

    // File system limits
    limits_.writable_cgroup_paths = {
        "/sys/fs/cgroup/cpu/",
        "/sys/fs/cgroup/pids/",
        "/sys/fs/cgroup/freezer/"
    };
    limits_.safe_sysctl_params = {
        "vm.swappiness",
        "vm.dirty_ratio",
        "vm.dirty_background_ratio",
        "vm.overcommit_memory",
        "vm.zone_reclaim_mode",
        "fs.inotify.max_user_watches",
        "fs.file-max",
        "net.core.rmem_max",
        "net.core.wmem_max"
    };
}

void GuardrailValidator::init_default_whitelist() {
    whitelist_.clear();

    // sysctl actions
    whitelist_.push_back({"sysctl", "^[a-zA-Z0-9./_-]+$", "^[a-zA-Z0-9_.-]+$"});

    // kill actions - PID must be numeric
    whitelist_.push_back({"kill", "^[0-9]+$", "^(TERM|KILL|HUP|[0-9]+)?$"});

    // cgroup actions - path must be valid
    whitelist_.push_back({"cgroup", "^/sys/fs/cgroup/[a-z]+/[a-zA-Z0-9_./-]+$", "^[0-9]+$"});

    // restart actions - service name
    whitelist_.push_back({"restart", "^[a-zA-Z0-9][a-zA-Z0-9_-]*$", ""});

    // memory offline - node number
    whitelist_.push_back({"memory_offline", "^[0-9]+$", "^[0-9]+$"});

    // log actions - always allowed
    whitelist_.push_back({"log", ".*", ".*"});
}

void GuardrailValidator::compile_patterns() {
    target_patterns_.clear();
    value_patterns_.clear();

    for (const auto& entry : whitelist_) {
        try {
            if (!entry.target_pattern.empty()) {
                target_patterns_[entry.action_type] =
                    std::regex(entry.target_pattern);
            }
            if (!entry.value_pattern.empty()) {
                value_patterns_[entry.action_type] =
                    std::regex(entry.value_pattern);
            }
        } catch (const std::regex_error& e) {
            std::cerr << "Invalid regex pattern for " << entry.action_type
                      << ": " << e.what() << std::endl;
        }
    }
}

// ============================================================================
// Helper Functions
// ============================================================================

double get_min_confidence(const std::string& action_type) {
    switch (get_action_severity(action_type)) {
        case ActionSeverity::SAFE:
            return MIN_CONFIDENCE_SAFE;
        case ActionSeverity::MODERATE:
            return MIN_CONFIDENCE_MODERATE;
        case ActionSeverity::RISKY:
            return MIN_CONFIDENCE_RISKY;
        case ActionSeverity::DANGEROUS:
            return MIN_CONFIDENCE_DANGEROUS;
        default:
            return MIN_CONFIDENCE_RISKY;
    }
}

ActionSeverity get_action_severity(const std::string& action_type) {
    static const std::unordered_map<std::string, ActionSeverity> severity_map = {
        {"log", ActionSeverity::SAFE},
        {"sysctl", ActionSeverity::MODERATE},
        {"cgroup", ActionSeverity::MODERATE},
        {"restart", ActionSeverity::RISKY},
        {"kill", ActionSeverity::DANGEROUS},
        {"memory_offline", ActionSeverity::DANGEROUS}
    };

    auto it = severity_map.find(action_type);
    if (it != severity_map.end()) {
        return it->second;
    }
    return ActionSeverity::RISKY;
}

} // namespace slm

// ============================================================================
// C API for Python bindings
// ============================================================================

#ifdef BUILD_PYTHON_BINDINGS

#include <Python.h>

extern "C" {

static slm::GuardrailValidator* get_validator(PyObject* obj) {
    return static_cast<slm::GuardrailValidator*>(
        PyCapsule_GetPointer(obj, "slmd_guardrail.Validator")
    );
}

static PyObject* validate_action(
    PyObject* self,
    PyObject* args,
    PyObject* kwargs
) {
    const char* action_type;
    const char* target;
    const char* value = "";

    if (!PyArg_ParseTuple(args, "ss|s", &action_type, &target, &value)) {
        return NULL;
    }

    // Get validator from module state
    PyObject* module = PyImport_ImportModule("slmd_guardrail");
    if (!module) {
        PyErr_SetString(PyExc_RuntimeError, "Failed to import module");
        return NULL;
    }

    PyObject* validator_obj = PyObject_GetAttrString(module, "_validator");
    if (!validator_obj) {
        PyErr_SetString(PyExc_RuntimeError, "Validator not initialized");
        return NULL;
    }

    auto* validator = get_validator(validator_obj);
    if (!validator) {
        PyErr_SetString(PyExc_RuntimeError, "Invalid validator");
        return NULL;
    }

    slm::ValidationResult result = validator->validate_action(
        action_type, target, value
    );

    // Return tuple (valid, error_message)
    return Py_BuildValue("(is)", result.valid, result.error_message.c_str());
}

static PyMethodDef module_methods[] = {
    {"validate_action", (PyCFunction)validate_action, METH_VARARGS,
     "Validate a guardrail action"},
    {NULL, NULL, 0, NULL}
};

#if PY_MAJOR_VERSION >= 3
static struct PyModuleDef module_def = {
    PyModuleDef_HEAD_INIT,
    "slmd_guardrail",
    "Guardrail validation module",
    -1,
    module_methods
};

PyMODINIT_FUNC PyInit_slmd_guardrail(void) {
    PyObject* module = PyModule_Create(&module_def);
    if (!module) return NULL;

    // Create validator instance
    auto* validator = new slm::GuardrailValidator();
    PyObject* validator_capsule = PyCapsule_New(
        validator, "slmd_guardrail.Validator", NULL
    );

    if (PyModule_AddObject(module, "_validator", validator_capsule) < 0) {
        delete validator;
        Py_DECREF(validator_capsule);
        Py_DECREF(module);
        return NULL;
    }

    return module;
}
#endif

} // extern "C"

#endif // BUILD_PYTHON_BINDINGS
