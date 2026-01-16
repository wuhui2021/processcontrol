//! Process Control Service - Main Entry Point
//!
//! Windows service for monitoring and controlling process access.

use service::ServiceBootstrap;
use shared::constants::SERVICE_NAME;
use tracing::info;
use tracing_subscriber;

fn init_logging() -> anyhow::Result<()> {
    // Create log directory
    let log_dir = directories::BaseDirs::new()
        .and_then(|bases| Some(bases.data_local_dir().to_path_buf()))
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join("ProcessControl")
        .join("logs");

    std::fs::create_dir_all(&log_dir)?;

    let _log_file = log_dir.join("service.log");

    // Check if running in console mode
    let args: Vec<String> = std::env::args().collect();
    let console_mode = args.len() > 1 && (args[1] == "--console" || args[1] == "-c");

    // Setup tracing subscriber
    let file_appender = tracing_appender::rolling::daily(&log_dir, "service");
    let (non_blocking_file, _guard) = tracing_appender::non_blocking(file_appender);

    if console_mode {
        // Console mode: output to both console and file
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_target(true)
            .with_thread_ids(true)
            .with_ansi(true)
            .with_writer(std::io::stdout)
            .init();

        // Also write to file in console mode
        let _file_guard = tracing_appender::non_blocking(
            tracing_appender::rolling::daily(&log_dir, "service")
        );
    } else {
        // Service mode: output to file only
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::INFO)
            .with_target(true)
            .with_thread_ids(true)
            .with_writer(non_blocking_file)
            .init();
    }

    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Initialize logging
    init_logging()?;

    info!("Process Control Service starting...");

    // Check command line arguments
    let args: Vec<String> = std::env::args().collect();

    let bootstrap = ServiceBootstrap::new(SERVICE_NAME.to_string());

    if args.len() > 1 {
        match args[1].as_str() {
            "--console" | "-c" => {
                // Run in console mode (for debugging)
                info!("Starting in console mode");
                bootstrap.run_as_console().await?;
            }
            "--install" => {
                // Install as Windows service
                info!("Installing Windows service...");
                install_service()?;
                return Ok(());
            }
            "--uninstall" => {
                // Uninstall Windows service
                info!("Uninstalling Windows service...");
                uninstall_service()?;
                return Ok(());
            }
            _ => {
                eprintln!("Unknown argument: {}", args[1]);
                eprintln!("Usage:");
                eprintln!("  {}          - Run as Windows service", args[0]);
                eprintln!("  {} --console  - Run in console mode", args[0]);
                eprintln!("  {} --install  - Install as Windows service", args[0]);
                eprintln!("  {} --uninstall - Uninstall Windows service", args[0]);
                return Err(anyhow::anyhow!("Unknown argument"));
            }
        }
    } else {
        // Run as Windows service
        #[cfg(windows)]
        {
            bootstrap.run_as_service()?;
        }

        #[cfg(not(windows))]
        {
            eprintln!("Windows services are not supported on this platform");
            eprintln!("Use --console flag to run in console mode");
            return Err(anyhow::anyhow!("Not supported on this platform"));
        }
    }

    Ok(())
}

#[cfg(windows)]
fn install_service() -> anyhow::Result<()> {
    use std::process::Command;

    // Check for administrator privileges
    if !is_admin() {
        return Err(anyhow::anyhow!(
            "Administrator privileges required. Please run as administrator."
        ));
    }

    let exe_path = std::env::current_exe()?;
    let exe_path_str = exe_path.to_string_lossy().to_string();

    // Build sc command arguments
    // Note: sc requires space after '=' for parameters
    let output = Command::new("sc")
        .args([
            "create",
            SERVICE_NAME,
            &format!("binPath= \"{}\"", exe_path_str),
            &format!("DisplayName= \"{}\"", shared::constants::SERVICE_DISPLAY_NAME),
            "start= auto",
        ])
        .output()?;

    if output.status.success() {
        println!("Service installed successfully");
        println!("Use 'sc start {}' to start the service", SERVICE_NAME);
        Ok(())
    } else {
        let error = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        Err(anyhow::anyhow!("Failed to install service:\nstdout: {}\nstderr: {}", stdout, error))
    }
}

#[cfg(windows)]
fn is_admin() -> bool {
    use windows::Win32::Security::TOKEN_QUERY;
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION};

    unsafe {
        let mut token = Default::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_ok() {
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut size = 0u32;
            if GetTokenInformation(token, TokenElevation, Some(std::ptr::from_mut(&mut elevation) as *mut _), std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut size).is_ok() {
                return elevation.TokenIsElevated != 0;
            }
        }
    }
    false
}

#[cfg(windows)]
fn uninstall_service() -> anyhow::Result<()> {
    use std::process::Command;

    // Check for administrator privileges
    if !is_admin() {
        return Err(anyhow::anyhow!(
            "Administrator privileges required. Please run as administrator."
        ));
    }

    let output = Command::new("sc")
        .args(["delete", SERVICE_NAME])
        .output()?;

    if output.status.success() {
        println!("Service uninstalled successfully");
        Ok(())
    } else {
        let error = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        Err(anyhow::anyhow!("Failed to uninstall service:\nstdout: {}\nstderr: {}", stdout, error))
    }
}
