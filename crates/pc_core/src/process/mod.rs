//! Process monitoring module.

pub mod monitor;
pub mod info;
pub mod classifier;

pub use monitor::{ProcessMonitor, ProcessEvent};
pub use info::ProcessInfo;
pub use classifier::{ProcessClassifier, get_categorized_processes, get_filtered_processes};
