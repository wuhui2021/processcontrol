//! Tauri application setup and main entry point.

use crate::state::AppState;
use crate::commands::*;
use tauri::Manager;

/// Run the Tauri application
pub fn run_app() {
    tauri::Builder::default()
        .manage(AppState::new())
        .invoke_handler(tauri::generate_handler![
            authenticate,
            get_processes,
            get_categorized_processes,
            get_applications,
            check_first_run,
            complete_first_run,
            get_rules,
            add_rule,
            update_rule,
            delete_rule,
            get_access_logs,
            get_system_events,
            get_config,
            terminate_process,
            logout,
        ])
        .setup(|app| {
            // Setup application with error handling
            let window = app.get_window("main").unwrap();

            // Set window title
            let _ = window.set_title("Process Control");

            // Set minimum window size
            let _ = window.set_min_size(Some(StdSize::new(800, 600)));

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|_app_handle, _event| {
            // Handle window events gracefully
            // This prevents crashes from window events
        });
}

use tauri::PhysicalSize;
type StdSize = PhysicalSize<u32>;
