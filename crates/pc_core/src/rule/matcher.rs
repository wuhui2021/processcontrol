//! Rule matcher implementation.

use shared::config::ProcessMatcherType;
use std::path::Path;

/// Rule matcher
pub struct RuleMatcher {
    matcher_type: ProcessMatcherType,
    pattern: String,
}

impl RuleMatcher {
    /// Create a new rule matcher
    pub fn new(matcher_type: ProcessMatcherType, pattern: String) -> Self {
        Self {
            matcher_type,
            pattern,
        }
    }

    /// Check if the given value matches the pattern
    pub fn matches(&self, value: &str) -> bool {
        match self.matcher_type {
            ProcessMatcherType::Exact => {
                value.eq_ignore_ascii_case(&self.pattern)
            }
            ProcessMatcherType::Wildcard => {
                self.wildcard_match(value, &self.pattern)
            }
            ProcessMatcherType::Regex => {
                match regex::Regex::new(&self.pattern) {
                    Ok(re) => re.is_match(value),
                    Err(_) => false,
                }
            }
        }
    }

    /// Check if the path matches the pattern
    pub fn matches_path(&self, path: &Path) -> bool {
        let path_str = path.to_string_lossy();
        self.matches(&path_str)
    }

    /// Wildcard matching (* and ?)
    fn wildcard_match(&self, text: &str, pattern: &str) -> bool {
        let pattern_lower = pattern.to_lowercase();
        let text_lower = text.to_lowercase();

        if pattern == "*" {
            return true;
        }

        // Simple wildcard matching
        let parts: Vec<&str> = pattern_lower.split('*').collect();
        if parts.len() == 1 {
            return text_lower == pattern_lower;
        }

        let mut pos = 0;
        for (i, part) in parts.iter().enumerate() {
            if i == 0 {
                // First part must match at the beginning
                if !text_lower.starts_with(part) {
                    return false;
                }
                pos = part.len();
            } else if i == parts.len() - 1 {
                // Last part must match at the end
                if !text_lower[pos..].ends_with(part) {
                    return false;
                }
            } else {
                // Middle parts must be found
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exact_match() {
        let matcher = RuleMatcher::new(ProcessMatcherType::Exact, "notepad.exe".to_string());
        assert!(matcher.matches("notepad.exe"));
        // Exact match is case-insensitive on Windows for process names
        assert!(matcher.matches("Notepad.exe"));
        assert!(matcher.matches("NOTEPAD.EXE"));
        assert!(!matcher.matches("calc.exe"));
    }

    #[test]
    fn test_wildcard_match() {
        let matcher = RuleMatcher::new(ProcessMatcherType::Wildcard, "*.exe".to_string());
        assert!(matcher.matches("notepad.exe"));
        assert!(matcher.matches("calc.exe"));
        assert!(!matcher.matches("document.txt"));

        let matcher2 = RuleMatcher::new(ProcessMatcherType::Wildcard, "notepad*".to_string());
        assert!(matcher2.matches("notepad.exe"));
        assert!(matcher2.matches("notepad++.exe"));
        assert!(!matcher2.matches("calc.exe"));
    }

    #[test]
    fn test_regex_match() {
        let matcher = RuleMatcher::new(ProcessMatcherType::Regex, r"^notepad.*\.exe$".to_string());
        assert!(matcher.matches("notepad.exe"));
        assert!(matcher.matches("notepad++.exe"));
        assert!(!matcher.matches("calc.exe"));
    }

    #[test]
    fn test_path_matching() {
        let matcher = RuleMatcher::new(ProcessMatcherType::Wildcard, "*\\Windows\\System32\\*".to_string());
        assert!(matcher.matches_path(Path::new("C:\\Windows\\System32\\notepad.exe")));
        assert!(!matcher.matches_path(Path::new("C:\\Program Files\\app.exe")));
    }
}
