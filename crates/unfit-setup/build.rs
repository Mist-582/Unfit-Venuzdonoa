fn main() {
    #[cfg(windows)]
    {
        let mut res = tauri_winres::WindowsResource::new();
        res.set_icon("../../src-tauri/icons/icon.ico");
        if std::env::var("PROFILE").as_deref() == Ok("release") {
            res.set_manifest(include_str!("../../src-tauri/app.manifest"));
        }
        res.compile().expect("failed to compile unfit-setup Windows resources");
    }
}
