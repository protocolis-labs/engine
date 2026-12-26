use crate::core::{
    child_path, find_apc, is_executable, path_from_env_dump, usual_folders, Apc, Platform,
};
use std::{
    cell::RefCell,
    env,
    ffi::OsString,
    io::{BufRead, BufReader, Read},
    net::{Ipv4Addr, TcpListener},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::Sender,
    thread,
    time::{Duration, Instant},
};

const PLATFORM: Platform = if cfg!(windows) {
    Platform::Windows
} else {
    Platform::Unix
};

/// The PATH a terminal would have. A Dock/Finder launch inherits launchd's short PATH, so
/// ask the person's login shell (interactive too: nvm and most PATH edits live in rc files).
/// Bounded: a shell that does not answer within 5 s is stopped and ignored.
#[cfg(unix)]
fn login_shell_path() -> Option<OsString> {
    use std::os::unix::process::CommandExt;
    const MARKER: &str = "__PROTOCOLIS_ENV__";
    let shell = env::var_os("SHELL")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| OsString::from("/bin/sh"));
    let mut child = Command::new(shell)
        .args([
            "-ilc",
            &format!("echo {MARKER}; /usr/bin/env; echo {MARKER}"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = thread::spawn(move || {
        let mut text = String::new();
        let _ = stdout.by_ref().take(1 << 20).read_to_string(&mut text);
        text
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            _ => {
                unsafe {
                    libc::kill(-(child.id() as i32), libc::SIGKILL);
                }
                let _ = child.wait();
                return None;
            }
        }
    }
    path_from_env_dump(&reader.join().ok()?, MARKER)
}

#[cfg(windows)]
fn login_shell_path() -> Option<OsString> {
    None
}

/// The fixed port when it is free, else any free port (the interface then starts with default
/// settings for this launch only).
pub fn usable_port(preferred: u16) -> u16 {
    if preferred == 0 || TcpListener::bind((Ipv4Addr::LOCALHOST, preferred)).is_ok() {
        preferred
    } else {
        0
    }
}

pub fn locate_apc(remembered: Option<&Path>) -> Result<(Apc, Option<OsString>), String> {
    let current = env::var_os("PATH");
    let usual_base = if cfg!(windows) {
        env::var_os("APPDATA").map(PathBuf::from)
    } else {
        env::var_os("HOME").map(PathBuf::from)
    };
    let usual = usual_folders(usual_base.as_deref(), PLATFORM);
    let shell: RefCell<Option<Option<OsString>>> = RefCell::new(None);
    let shell_path = || {
        shell
            .borrow_mut()
            .get_or_insert_with(login_shell_path)
            .clone()
    };
    let searched = current
        .clone()
        .into_iter()
        .chain(std::iter::once_with(&shell_path).flatten())
        .chain(env::join_paths(&usual).ok());
    let apc = find_apc(
        env::var_os("PROTOCOLIS_APC").as_deref(),
        remembered,
        searched,
        PLATFORM,
        is_executable,
    )?;
    let path = child_path(
        &apc.path,
        shell.borrow().clone().flatten().as_deref(),
        current.as_deref(),
        &usual,
    );
    Ok((apc, path))
}

pub fn spawn(
    _: &tauri::AppHandle,
    bridge: &Path,
    engine: crate::terms::Engine,
    port: u16,
) -> Result<(Child, Apc), String> {
    if !bridge.is_file() {
        return Err(
            "The bundled viewer adapter is missing. Rebuild or reinstall Protocolis.".into(),
        );
    }
    // Node's NODE_OPTIONS quoting is independent of shell quoting. No shell is used here.
    let preload = bridge.to_string_lossy().replace('\\', "/");
    if preload.contains(['"', '\n', '\r']) {
        return Err("The application path cannot contain quotes or newlines.".into());
    }
    let options = format!(
        "{} --require \"{}\"",
        env::var("NODE_OPTIONS").unwrap_or_default(),
        preload
    );
    let mut command = engine.command();
    let apc = engine.apc;
    command
        .args(["viewer", "--port", &port.to_string()])
        .env("NODE_OPTIONS", options)
        .env("PROTOCOLIS_DESKTOP_CHILD", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW};
        // Rust's Command handles .cmd/.bat escaping; never construct `cmd /c` text.
        command.creation_flags(CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
    }
    command
        .spawn()
        .map(|child| (child, apc))
        .map_err(|e| format!("Could not start apc viewer: {e}"))
}

/// The command remembered from a launch that named it with PROTOCOLIS_APC.
pub fn remembered_apc(file: &Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(file).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    value
        .get("apc")?
        .as_str()
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

/// Written whole beside the target, then renamed into place.
pub fn remember_apc(file: &Path, apc: &Path) -> Result<(), String> {
    let dir = file.parent().ok_or("No settings folder.")?;
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let body = serde_json::json!({ "apc": apc.to_string_lossy() }).to_string() + "\n";
    let temp = dir.join(format!(".engine.json.{}", std::process::id()));
    std::fs::write(&temp, body).map_err(|e| e.to_string())?;
    std::fs::rename(&temp, file).map_err(|e| {
        let _ = std::fs::remove_file(&temp);
        e.to_string()
    })
}

pub enum Event {
    Start,
    TermsAgreed(Box<crate::terms::Review>),
    Quit,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Hide,
    CloseReady(String, bool),
    Line(u64, bool, String),
}

pub fn pipe(reader: impl Read + Send + 'static, generation: u64, stderr: bool, tx: Sender<Event>) {
    thread::spawn(move || {
        let mut reader = BufReader::new(reader);
        loop {
            let mut line = Vec::new();
            match reader.by_ref().take(8193).read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if line.len() > 8192 {
                        let _ = tx.send(Event::Line(
                            generation,
                            true,
                            "Viewer output exceeded the 8 KiB line limit.".into(),
                        ));
                        break;
                    }
                    if tx
                        .send(Event::Line(
                            generation,
                            stderr,
                            String::from_utf8_lossy(&line).into_owned(),
                        ))
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });
}

/// EOF requests the viewer's own SIGINT handler, including on Windows.
/// Only the child we spawned can be stopped; no process-name matching or record deletion.
pub fn stop(child: &mut Child) -> bool {
    drop(child.stdin.take());
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => thread::sleep(Duration::from_millis(25)),
            Err(_) => break,
        }
    }
    #[cfg(unix)]
    unsafe {
        // This process group was created by spawn(), never inherited from the desktop.
        libc::kill(-(child.id() as i32), libc::SIGKILL);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = Command::new("taskkill.exe")
            .args(["/PID", &child.id().to_string(), "/T", "/F"])
            .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW)
            .output();
    }
    let _ = child.kill();
    let _ = child.wait();
    false
}

/// Shows a checked vault path in the file manager: Finder or Explorer selects the file; on Linux
/// its folder opens. No shell; the caller has checked the path is an absolute, existing .kdbx.
pub fn reveal(file: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let spawned = Command::new("/usr/bin/open").arg("-R").arg(file).spawn();
    #[cfg(target_os = "linux")]
    let spawned = Command::new("xdg-open")
        .arg(file.parent().unwrap_or(file))
        .spawn();
    #[cfg(windows)]
    let spawned = {
        use std::os::windows::process::CommandExt;
        // Explorer wants `/select,"<path>"` as one raw argument; Windows paths cannot hold quotes.
        Command::new("explorer.exe")
            .raw_arg(format!("/select,\"{}\"", file.display()))
            .spawn()
    };
    let mut child = spawned.map_err(|e| format!("Could not open the file manager: {e}"))?;
    thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

pub fn open_external(url: &url::Url) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let result = Command::new("/usr/bin/open").arg(url.as_str()).spawn();
    #[cfg(target_os = "linux")]
    let result = Command::new("xdg-open").arg(url.as_str()).spawn();
    #[cfg(unix)]
    {
        let mut child = result.map_err(|e| format!("Could not open the default browser: {e}"))?;
        thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::{Shell::ShellExecuteW, WindowsAndMessaging::SW_SHOWNORMAL};
        let verb: Vec<u16> = "open\0".encode_utf16().collect();
        let target: Vec<u16> = url.as_str().encode_utf16().chain(Some(0)).collect();
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };
        if result as isize > 32 {
            Ok(())
        } else {
            Err("Could not open the default browser.".into())
        }
    }
}
