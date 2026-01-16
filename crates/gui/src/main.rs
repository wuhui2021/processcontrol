//! Process Control GUI - Main Entry Point
//!
//! Tauri-based desktop application for Process Control.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    gui::run_app()
}
