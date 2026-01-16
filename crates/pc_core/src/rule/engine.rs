//! Rule engine implementation.

use super::matcher::RuleMatcher;
use crate::process::info::ProcessInfo;
use crate::error::{CoreError, CoreResult};
use chrono::{Datelike, Utc};
use shared::config::{RuleAction, TimeWindow};
use shared::types::Rule;
use std::collections::HashMap;
use tracing::{debug, info};

/// Access control decision
#[derive(Debug, Clone)]
pub enum AccessDecision {
    /// Allow the process
    Allow,
    /// Block the process
    Block { reason: String },
    /// Limit with remaining time
    Limit { remaining_seconds: u64 },
}

/// Rule engine
pub struct RuleEngine {
    rules: HashMap<String, Rule>,
    matchers: HashMap<String, RuleMatcher>,
}

impl RuleEngine {
    /// Create a new rule engine
    pub fn new() -> Self {
        Self {
            rules: HashMap::new(),
            matchers: HashMap::new(),
        }
    }

    /// Load rules from a list
    pub fn load_rules(&mut self, rules: Vec<Rule>) -> CoreResult<()> {
        for rule in rules {
            self.add_rule(rule)?;
        }
        info!("Loaded {} rules into engine", self.rules.len());
        Ok(())
    }

    /// Add a rule to the engine
    pub fn add_rule(&mut self, rule: Rule) -> CoreResult<()> {
        // Validate rule
        if rule.name.is_empty() {
            return Err(CoreError::InvalidRule("Rule name cannot be empty".to_string()));
        }

        if rule.process_name.is_none() && rule.executable_path.is_none() {
            return Err(CoreError::InvalidRule(
                "Rule must have either process_name or executable_path".to_string()
            ));
        }

        // Create matcher for process name
        if let Some(pattern) = &rule.process_name {
            let matcher = RuleMatcher::new(
                rule.match_type,
                pattern.clone()
            );
            self.matchers.insert(rule.id.clone(), matcher);
        }

        let rule_name = rule.name.clone();
        self.rules.insert(rule.id.clone(), rule);
        debug!("Added rule: {}", rule_name);
        Ok(())
    }

    /// Remove a rule from the engine
    pub fn remove_rule(&mut self, rule_id: &str) -> CoreResult<()> {
        if self.rules.remove(rule_id).is_none() {
            return Err(CoreError::RuleNotFound(rule_id.to_string()));
        }
        self.matchers.remove(rule_id);
        debug!("Removed rule: {}", rule_id);
        Ok(())
    }

    /// Get a rule by ID
    pub fn get_rule(&self, rule_id: &str) -> Option<&Rule> {
        self.rules.get(rule_id)
    }

    /// Get all rules
    pub fn get_all_rules(&self) -> Vec<Rule> {
        self.rules.values().cloned().collect()
    }

    /// Get all enabled rules
    pub fn get_enabled_rules(&self) -> Vec<Rule> {
        self.rules.values()
            .filter(|r| r.enabled)
            .cloned()
            .collect()
    }

    /// Find matching rules for a process
    pub fn find_matching_rules(&self, process: &ProcessInfo) -> Vec<&Rule> {
        let mut matching = Vec::new();

        for rule in self.rules.values().filter(|r| r.enabled) {
            if self.matches_rule(process, rule) {
                matching.push(rule);
            }
        }

        matching
    }

    /// Check if a process matches a rule
    fn matches_rule(&self, process: &ProcessInfo, rule: &Rule) -> bool {
        // Check process name
        if let Some(pattern) = &rule.process_name {
            if let Some(matcher) = self.matchers.get(&rule.id) {
                if !matcher.matches(&process.name) {
                    return false;
                }
            } else {
                // Direct comparison
                if !process.name.eq_ignore_ascii_case(pattern) {
                    return false;
                }
            }
        }

        // Check executable path
        if let Some(path_pattern) = &rule.executable_path {
            if let Some(exe_path) = &process.executable_path {
                let path_str = exe_path.to_string_lossy();
                if !path_str.eq_ignore_ascii_case(path_pattern)
                    && !self.wildcard_match(&path_str, path_pattern) {
                    return false;
                }
            } else {
                return false;
            }
        }

        // Check time windows
        if !rule.time_windows.is_empty() {
            if !self.is_within_time_windows(&rule.time_windows) {
                return false;
            }
        }

        true
    }

    /// Check if current time is within any time window
    fn is_within_time_windows(&self, time_windows: &[TimeWindow]) -> bool {
        let now = Utc::now();
        let current_time = now.time();
        let current_day = now.weekday().number_from_monday();

        for window in time_windows {
            if !window.days.contains(&(current_day as u8)) {
                continue;
            }

            if let (Ok(start), Ok(end)) = (
                chrono::NaiveTime::parse_from_str(&window.start, "%H:%M"),
                chrono::NaiveTime::parse_from_str(&window.end, "%H:%M"),
            ) {
                if current_time >= start && current_time <= end {
                    return true;
                }
            }
        }

        false
    }

    /// Make an access decision for a process
    pub fn make_decision(&self, process: &ProcessInfo) -> AccessDecision {
        let matching_rules = self.find_matching_rules(process);

        if matching_rules.is_empty() {
            // No matching rules - allow by default
            return AccessDecision::Allow;
        }

        // Find the most restrictive matching rule
        for rule in matching_rules {
            match rule.action {
                RuleAction::Block => {
                    return AccessDecision::Block {
                        reason: format!("Blocked by rule: {}", rule.name)
                    };
                }
                RuleAction::Allow => {
                    // Continue checking other rules
                    continue;
                }
                RuleAction::TimeLimit => {
                    if let Some(limit) = rule.time_limit_seconds {
                        return AccessDecision::Limit {
                            remaining_seconds: limit
                        };
                    }
                }
            }
        }

        // Default to allow if no blocking rule found
        AccessDecision::Allow
    }

    /// Simple wildcard matching
    fn wildcard_match(&self, text: &str, pattern: &str) -> bool {
        let pattern_lower = pattern.to_lowercase();
        let text_lower = text.to_lowercase();

        if pattern == "*" {
            return true;
        }

        let parts: Vec<&str> = pattern_lower.split('*').collect();
        if parts.len() == 1 {
            return text_lower == pattern_lower;
        }

        let mut pos = 0;
        for (i, part) in parts.iter().enumerate() {
            if i == 0 {
                if !text_lower.starts_with(part) {
                    return false;
                }
                pos = part.len();
            } else if i == parts.len() - 1 {
                if !text_lower[pos..].ends_with(part) {
                    return false;
                }
            } else {
                if let Some(new_pos) = text_lower[pos..].find(part) {
                    pos += new_pos + part.len();
                } else {
                    return false;
                }
            }
        }

        true
    }
}

impl Default for RuleEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shared::config::{ProcessMatcherType, RuleAction};
    use uuid::Uuid;

    fn create_test_rule(name: &str, process_name: &str, action: RuleAction) -> Rule {
        Rule {
            id: Uuid::new_v4().to_string(),
            name: name.to_string(),
            description: None,
            enabled: true,
            match_type: ProcessMatcherType::Exact,
            process_name: Some(process_name.to_string()),
            executable_path: None,
            action,
            time_limit_seconds: None,
            time_windows: Vec::new(),
            created_at: Utc::now(),
            updated_at: Utc::now(),
            created_by: None,
        }
    }

    #[test]
    fn test_add_rule() {
        let mut engine = RuleEngine::new();
        let rule = create_test_rule("Block Notepad", "notepad.exe", RuleAction::Block);

        let result = engine.add_rule(rule);
        assert!(result.is_ok());
        assert_eq!(engine.get_all_rules().len(), 1);
    }

    #[test]
    fn test_remove_rule() {
        let mut engine = RuleEngine::new();
        let rule = create_test_rule("Block Notepad", "notepad.exe", RuleAction::Block);
        let rule_id = rule.id.clone();

        engine.add_rule(rule).unwrap();
        assert_eq!(engine.get_all_rules().len(), 1);

        let result = engine.remove_rule(&rule_id);
        assert!(result.is_ok());
        assert_eq!(engine.get_all_rules().len(), 0);
    }

    #[test]
    fn test_make_decision_block() {
        let mut engine = RuleEngine::new();
        let rule = create_test_rule("Block Notepad", "notepad.exe", RuleAction::Block);
        engine.add_rule(rule).unwrap();

        let process = ProcessInfo {
            pid: 1234,
            parent_pid: None,
            name: "notepad.exe".to_string(),
            executable_path: Some("C:\\Windows\\System32\\notepad.exe".into()),
            start_time: Utc::now(),
            user: None,
            command_line: None,
            working_directory: None,
            is_system: false,
        };

        let decision = engine.make_decision(&process);
        match decision {
            AccessDecision::Block { .. } => {}
            _ => panic!("Expected Block decision"),
        }
    }

    #[test]
    fn test_make_decision_allow() {
        let engine = RuleEngine::new();

        let process = ProcessInfo {
            pid: 1234,
            parent_pid: None,
            name: "notepad.exe".to_string(),
            executable_path: Some("C:\\Windows\\System32\\notepad.exe".into()),
            start_time: Utc::now(),
            user: None,
            command_line: None,
            working_directory: None,
            is_system: false,
        };

        let decision = engine.make_decision(&process);
        match decision {
            AccessDecision::Allow => {}
            _ => panic!("Expected Allow decision"),
        }
    }
}
