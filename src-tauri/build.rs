fn main() {
    #[cfg(windows)]
    {
        let mut windows = tauri_build::WindowsAttributes::new().window_icon_path("icons/icon.ico");
        // Embed requireAdministrator manifest in release binaries so `cargo test` in debug profile
        // can execute test harnesses without UAC elevation error 740.
        if std::env::var("PROFILE").as_deref() == Ok("release") {
            windows = windows.app_manifest(include_str!("app.manifest"));
        }
        let attrs = tauri_build::Attributes::new().windows_attributes(windows);
        tauri_build::try_build(attrs).expect("failed to run tauri-build");
    }

    #[cfg(not(windows))]
    {
        tauri_build::build();
    }
}
