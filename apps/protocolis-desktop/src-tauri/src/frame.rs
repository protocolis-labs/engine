//! Frame controls belong to the invoking main window. Close must emit CloseRequested so the
//! edition's lifecycle gets its usual chance to hide the viewer and save pending work.
use crate::{core, Shared};
use std::sync::Arc;
use tauri::WebviewWindow;

#[cfg(not(target_os = "macos"))]
pub const SCRIPT: &str = include_str!("frame.js");

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Action {
    State,
    Minimize,
    ToggleMaximize,
    Close,
    Quit,
}

#[tauri::command]
pub fn desktop_frame(
    window: WebviewWindow,
    state: tauri::State<'_, Arc<Shared>>,
    action: Action,
) -> Result<bool, ()> {
    let url = window.url().map_err(|_| ())?;
    if window.label() != "main"
        || !(core::splash_url(&url)
            || core::same_viewer(&url, state.origin.lock().unwrap().as_ref()))
    {
        return Err(());
    }
    match action {
        Action::State => window.is_maximized(),
        Action::Minimize => window.minimize().map(|_| false),
        Action::Close => window.close().map(|_| false),
        Action::Quit => state
            .tx
            .send(crate::Event::Quit)
            .map(|_| false)
            .map_err(|_| tauri::Error::WindowNotFound),
        Action::ToggleMaximize => {
            let maximized = window.is_maximized().map_err(|_| ())?;
            if maximized {
                window.unmaximize()
            } else {
                window.maximize()
            }
            .map(|_| !maximized)
        }
    }
    .map_err(|_| ())
}

#[cfg(target_os = "macos")]
pub fn install_hover_buttons(window: &WebviewWindow) -> tauri::Result<()> {
    extern "C" {
        fn protocolis_install_hover_buttons(window: *mut std::ffi::c_void);
    }
    // Called during main-thread setup, after Tauri creates the titled overlay window.
    unsafe { protocolis_install_hover_buttons(window.ns_window()?) };
    Ok(())
}
