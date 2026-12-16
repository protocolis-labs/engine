//! LOCAL only. The shell owns the CLI, review generation, and decision. A viewer page
//! cannot select a command, supply legal text, or request consent via navigation.
use crate::{core::Apc, process::Event, Shared};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    ffi::OsString,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{atomic::Ordering, Arc},
    time::{Duration, Instant},
};
use tauri::Manager;

const UPDATE: &str = "Could not verify Protocolis 1.x terms. Update the engine and retry.";
const CHANGED: &str = "The engine or terms changed. Retry to review the current documents.";

pub(crate) struct Engine {
    pub(crate) apc: Apc,
    path: Option<OsString>,
    settings: PathBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Status {
    version: String,
    engine: String,
    required: bool,
    terms: String,
    license: String,
    digest: String,
}

impl Status {
    fn validate(&self) -> Result<(), String> {
        let mut parts = self.engine.split('.');
        if parts.next() != Some("1")
            || !(0..2).all(|_| {
                parts
                    .next()
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
            })
            || parts.next().is_some()
            || self.version != "1.0"
            || self.terms.trim().is_empty()
            || self.license.trim().is_empty()
            || self.digest.len() != 64
            || !self
                .digest
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(UPDATE.into());
        }
        Ok(())
    }

    fn changed(&self, other: &Status) -> bool {
        self.engine != other.engine
            || self.version != other.version
            || self.digest != other.digest
            || self.terms != other.terms
            || self.license != other.license
    }
}

impl Engine {
    fn resolve(_: u16, engine_file: Option<&Path>) -> Result<Self, String> {
        use crate::process;
        let remembered = engine_file.and_then(process::remembered_apc);
        let (apc, path) = process::locate_apc(remembered.as_deref())?;
        if !apc.path.is_absolute() {
            return Err("Choose an absolute APC executable path.".into());
        }
        let settings = std::env::var_os("APC_SETTINGS_ROOT")
            .filter(|p| !p.to_string_lossy().trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                #[cfg(windows)]
                {
                    std::env::var_os("APPDATA")
                        .filter(|p| !p.is_empty())
                        .map(PathBuf::from)
                        .or_else(dirs::home_dir)
                        .map(|p| p.join("apc"))
                }
                #[cfg(target_os = "linux")]
                {
                    std::env::var_os("XDG_CONFIG_HOME")
                        .map(PathBuf::from)
                        .filter(|p| p.is_absolute())
                        .or_else(|| dirs::home_dir().map(|p| p.join(".config")))
                        .map(|p| p.join("apc"))
                }
                #[cfg(target_os = "macos")]
                {
                    dirs::home_dir().map(|p| p.join("Library/Application Support/apc"))
                }
            })
            .filter(|p| p.is_absolute() && p.to_str().is_some())
            .ok_or("The APC settings folder must be absolute.")?;
        Ok(Self {
            apc,
            path,
            settings,
        })
    }

    pub(crate) fn command(&self) -> Command {
        let mut cmd = Command::new(&self.apc.path);
        if let Some(path) = &self.path {
            cmd.env("PATH", path);
        }
        cmd.env("APC_SETTINGS_ROOT", &self.settings)
            .env_remove("PROTOCOLIS_ACCEPT_TERMS");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
        }
        cmd
    }

    fn run(&self, args: &[&str]) -> Result<Vec<u8>, String> {
        const MAX: usize = 1024 * 1024;
        let mut child = self
            .command()
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| UPDATE)?;
        let stdout = child.stdout.take().ok_or(UPDATE)?;
        let (send, recv) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            if stdout
                .take((MAX + 1) as u64)
                .read_to_end(&mut bytes)
                .is_ok()
                && bytes.len() <= MAX
            {
                let _ = send.send(bytes);
            }
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => {
                    return recv
                        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                        .map_err(|_| UPDATE.into())
                }
                Ok(Some(_)) => return Err(UPDATE.into()),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("The terms check did not finish. No viewer was opened.".into());
                }
            }
        }
    }

    fn status(&self) -> Result<Status, String> {
        let output = self.run(&["--terms-status"])?;
        // A derived serde struct also accepts a positional array. The contract
        // requires a single named object, not a sequence of lookalike fields.
        if !output.starts_with(b"{") || !output.ends_with(b"\n") {
            return Err(UPDATE.into());
        }
        let status: Status = serde_json::from_slice(&output).map_err(|_| UPDATE)?;
        status.validate()?;
        Ok(status)
    }
}

pub(crate) struct Review {
    pub(crate) generation: u64,
    engine: Engine,
    doc: Status,
    presented: bool,
}

// The controller consumes one decision. A new Start invalidates the previous pending review.
pub(crate) fn authorize(
    app: &tauri::AppHandle,
    shared: &Shared,
    port: u16,
    engine_file: Option<&Path>,
    generation: u64,
    decision: Option<Box<Review>>,
) -> Result<Option<(Engine, String)>, String> {
    shared.review.lock().unwrap().take();
    let (engine, status) = if let Some(review) = decision {
        let Review { engine, doc, .. } = *review;
        let current = engine.status()?;
        if doc.changed(&current) {
            return Err(CHANGED.into());
        }
        if current.required {
            engine
                .run(&["--accept-terms", &doc.digest])
                .map_err(|_| "Could not confirm agreement. Retry to check the current terms.")?;
        }
        let checked = engine.status()?;
        if doc.changed(&checked) {
            return Err(CHANGED.into());
        }
        if checked.required {
            return Err("Agreement could not be verified. No viewer was opened.".into());
        }
        (engine, checked)
    } else {
        let engine = Engine::resolve(port, engine_file)?;
        let doc = engine.status()?;
        (engine, doc)
    };
    if !status.required {
        return Ok(Some((engine, status.engine)));
    }
    let window = app
        .get_webview_window("main")
        .ok_or("Missing terms window.")?;
    *shared.review.lock().unwrap() = Some(Review {
        generation,
        engine,
        doc: status,
        presented: false,
    });
    if window.navigate(review_url(generation)).is_err() {
        shared.review.lock().unwrap().take();
        return Err("Could not display the local terms.".into());
    }
    Ok(None)
}

fn review_url(generation: u64) -> url::Url {
    let mut url = crate::splash();
    url.set_fragment(Some(&format!("terms={generation}")));
    url
}

fn save(doc: &Status) -> Result<Value, String> {
    let name = format!("Protocolis-terms-{}.txt", doc.digest);
    let dest = dirs::download_dir()
        .ok_or("No Downloads folder.")?
        .join(&name);
    let mut file = std::fs::File::create_new(dest).map_err(|_| "Could not create a new copy.")?;
    write!(
        file,
        "Protocolis terms {} · Engine {}\n\n{}\n\n{}",
        doc.version, doc.engine, doc.terms, doc.license
    )
    .map_err(|_| "Could not save both documents.")?;
    Ok(Value::String(format!("Saved {name} in Downloads.")))
}

#[tauri::command]
pub(crate) fn desktop_terms(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<Shared>>,
    generation: u64,
    action: String,
    digest: Option<String>,
) -> Result<Value, String> {
    const INVALID: &str = "No current local terms review.";
    if window.label() != "main"
        || window.url().ok() != Some(review_url(generation))
        || state.origin.lock().unwrap().is_some()
        || state.finishing.load(Ordering::SeqCst)
    {
        return Err(INVALID.into());
    }
    let mut pending = state.review.lock().unwrap();
    let review = pending
        .as_mut()
        .filter(|r| r.generation == generation)
        .ok_or(INVALID)?;
    match action.as_str() {
        "read" => {
            let text = serde_json::to_value(&review.doc).map_err(|_| INVALID)?;
            review.presented = true;
            Ok(text)
        }
        "save" if review.presented => save(&review.doc),
        "decline" => {
            pending.take();
            state.tx.send(Event::Quit).map_err(|_| INVALID)?;
            Ok(Value::Null)
        }
        "accept" if review.presented && digest.as_ref() == Some(&review.doc.digest) => {
            let agreed = pending.take().ok_or(INVALID)?;
            state
                .tx
                .send(Event::TermsAgreed(Box::new(agreed)))
                .map_err(|_| INVALID)?;
            Ok(Value::Null)
        }
        _ => Err(INVALID.into()),
    }
}
