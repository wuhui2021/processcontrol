use std::path::Path as StdPath;

fn main() {
    // Check if icon exists
    let icon_path = StdPath::new("icons/icon.ico");

    if !icon_path.exists() {
        // Create a simple icons directory structure for development
        println!("cargo:warning=Icon files not found. For production, add icons to icons/ directory");
        println!("cargo:warning=Using default build configuration without embedded resources");

        // Use try_build which returns a Result
        let attrs = tauri_build::Attributes::new();
        let _ = tauri_build::try_build(attrs);
        return;
    }

    // Normal build with icons
    tauri_build::build();
}
