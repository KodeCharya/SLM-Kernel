/**
 * slmd_guardrail.h - Guardrail Validator Header
 *
 * This header defines the interface for the deterministic guardrail validator
 * that ensures model outputs cannot cause catastrophic system modifications.
 *
 * The guardrail validates:
 * - Action type is in the whitelist
 * - Target is valid and safe
 * - Value is within acceptable bounds
 * - Dry-run mode for testing
 *
 * Author: SLM Kernel Team
 * License: GPL v2
 * Version: 1.0
 */

#ifndef SLMD_GUARDRAIL_H
#define SLMD_GUARDRAIL_H

#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <regex>
#include <cstdint>

namespace slm {

/**
 * Validation result structure
 */
struct ValidationResult {
    bool valid;
    std::string error_message;
    double confidence_penalty;
    std::vector<std::string> warnings;

    static ValidationResult success() {
        return {true, "", 0.0, {}};
    }

    static ValidationResult failure(const std::string& error) {
        return {false, error, 1.0, {}};
    }
};

/**
 * Action whitelist entry
 */
struct WhitelistEntry {
    std::string action_type;
    std::string target_pattern;  // regex pattern
    std::string value_pattern;   // regex pattern (optional)
    double max_confidence_boost;
    std::vector<std::string> required_tags;
};

/**
 * System limits configuration
 */
struct SystemLimits {
    // Process limits
    int max_processes_killable;
    int min_signal_number;
    int max_signal_number;

    // Memory limits
    uint64_t max_memory_offline_mb;
    uint64_t min_free_memory_mb;

    // CPU limits
    int max_cpu_offline;
    int min_online_cpus;

    // File system limits
    std::unordered_set<std::string> writable_cgroup_paths;
    std::unordered_set<std::string> safe_sysctl_params;
};

/**
 * GuardrailValidator class
 *
 * Performs deterministic validation of remediation actions to prevent
 * catastrophic failures from model hallucination or unexpected outputs.
 */
class GuardrailValidator {
public:
    /**
     * Constructor with default configuration
     */
    GuardrailValidator();

    /**
     * Constructor with custom limits
     */
    explicit GuardrailValidator(const SystemLimits& limits);

    /**
     * Destructor
     */
    ~GuardrailValidator();

    /**
     * Validate an action
     *
     * @param action_type Type of action (sysctl, kill, cgroup, restart, etc.)
     * @param target Target identifier (PID, sysctl param, cgroup path, etc.)
     * @param value Action value/parameter
     * @return ValidationResult indicating if action is allowed
     */
    ValidationResult validate_action(
        const std::string& action_type,
        const std::string& target,
        const std::string& value
    );

    /**
     * Validate action with additional context
     */
    ValidationResult validate_action_extended(
        const std::string& action_type,
        const std::string& target,
        const std::string& value,
        double model_confidence,
        const std::unordered_map<std::string, std::string>& context
    );

    /**
     * Check if action type is in whitelist
     */
    bool is_action_allowed(const std::string& action_type) const;

    /**
     * Check if target matches whitelist pattern
     */
    bool is_target_safe(const std::string& action_type, const std::string& target) const;

    /**
     * Check if value is within acceptable bounds
     */
    bool is_value_safe(const std::string& action_type, const std::string& value) const;

    /**
     * Apply confidence penalty for risky actions
     */
    double apply_confidence_penalty(double original_confidence, const std::string& action_type) const;

    /**
     * Load whitelist from file
     */
    bool load_whitelist(const std::string& filepath);

    /**
     * Add custom whitelist entry
     */
    void add_whitelist_entry(const WhitelistEntry& entry);

    /**
     * Update system limits
     */
    void update_limits(const SystemLimits& limits);

    /**
     * Get current system limits
     */
    const SystemLimits& get_limits() const { return limits_; }

    /**
     * Perform dry-run validation
     */
    ValidationResult dry_run(
        const std::string& action_type,
        const std::string& target,
        const std::string& value
    );

    /**
     * Get validation statistics
     */
    struct Stats {
        uint64_t total_validations;
        uint64_t passed_validations;
        uint64_t failed_validations;
        uint64_t dry_run_validations;
        std::unordered_map<std::string, uint64_t> failures_by_type;
    };
    Stats get_stats() const;

private:
    SystemLimits limits_;
    std::vector<WhitelistEntry> whitelist_;

    // Pre-compiled regex patterns
    std::unordered_map<std::string, std::regex> target_patterns_;
    std::unordered_map<std::string, std::regex> value_patterns_;

    // Statistics
    mutable Stats stats_;

    // Initialization
    void init_default_whitelist();
    void compile_patterns();
    void init_default_limits();

    // Internal validation helpers
    ValidationResult validate_sysctl(const std::string& target, const std::string& value);
    ValidationResult validate_kill(const std::string& target, const std::string& value);
    ValidationResult validate_cgroup(const std::string& target, const std::string& value);
    ValidationResult validate_restart(const std::string& target, const std::string& value);
    ValidationResult validate_memory_offline(const std::string& target, const std::string& value);

    // Safety checks
    bool is_safe_pid(const std::string& pid_str) const;
    bool is_safe_signal(int signal_num) const;
    bool is_safe_sysctl_param(const std::string& param) const;
    bool is_safe_cgroup_path(const std::string& path) const;

    // Pattern matching
    bool match_pattern(const std::string& pattern, const std::string& value) const;
};

/**
 * Action severity classification
 */
enum class ActionSeverity {
    SAFE,           // Can be executed with low confidence
    MODERATE,       // Requires moderate confidence
    RISKY,          // Requires high confidence
    DANGEROUS       // Requires very high confidence (>0.95)
};

/**
 * Get severity for action type
 */
ActionSeverity get_action_severity(const std::string& action_type);

} // namespace slm

#endif // SLMD_GUARDRAIL_H
