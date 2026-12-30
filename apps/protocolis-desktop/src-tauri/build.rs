fn main() {
    #[cfg(target_os = "macos")]
    cc::Build::new()
        .file("src/frame-macos.m")
        .flag("-fobjc-arc")
        .compile("protocolis_frame");
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(
        tauri_build::AppManifest::new().commands(&[
            "desktop_frame",
            "desktop_terms",
            "reveal_vault",
            "close_ready",
            "remember_theme",
            "remember_preferences",
            "update_state", "update_check", "update_start", "update_cancel", "update_defer", "update_finish",
        ]),
    ))
    .expect("failed to run tauri-build");
}
