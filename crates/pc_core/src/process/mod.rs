//! Process and application management module.

pub mod monitor;
pub mod info;
pub mod classifier;
pub mod scanner;

pub use monitor::{ProcessMonitor, ProcessEvent};
pub use info::ProcessInfo;
pub use classifier::{ProcessClassifier, get_categorized_processes, get_filtered_processes};
pub use scanner::{AppScanner, DetectedApp, AppType};
