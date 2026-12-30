#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod appearance;
mod close;
mod core;
mod frame;
mod prefs;
mod process;
mod system_look;
mod terms;
use appearance::Appearance;
use close::{valid_ack_source, CloseGate, CloseResult};
use core::viewer_port;
use core::{external_link, redact, same_viewer, splash_url, Apc, StartupParser};
use process::Event;
use serde_json::json;
use std::{
    fs,
    path::PathBuf,
    process::{Child, Command},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};
use tauri::{
    webview::{NewWindowResponse, PageLoadEvent},
    Manager, RunEvent, WebviewUrl, WebviewWindowBuilder,
};
use url::Url;

struct Shared {
    origin: Mutex<Option<Url>>,
    review: Mutex<Option<terms::Review>>,
    appearance: Mutex<(Option<PathBuf>, Appearance)>,
    look: Mutex<Option<system_look::Look>>,
    prefs: Mutex<prefs::Store>,
    failed: AtomicBool,
    finishing: AtomicBool,
    tx: mpsc::Sender<Event>,
}
fn update_engine_path() -> Result<(PathBuf, PathBuf), String> {
    let apc = std::env::var_os("PROTOCOLIS_APC").ok_or("The engine path is unavailable.")?;
    let apc = PathBuf::from(apc);
    let package = apc.parent().and_then(|p| p.parent()).ok_or("The engine package path is unavailable.")?.to_path_buf();
    Ok((package, apc))
}
fn update_state_root() -> Result<PathBuf, String> {
    std::env::var_os("APC_SETTINGS_ROOT").map(PathBuf::from).filter(|root| root.is_absolute()).ok_or_else(|| "The desktop settings path is unavailable.".into())
}
fn update_authorized(window: &tauri::WebviewWindow, state: &Shared) -> Result<(), String> {
    let url = window.url().map_err(|_| "Unknown window origin.")?;
    if window.label() == "main" && same_viewer(&url, state.origin.lock().unwrap().as_ref()) { Ok(()) } else { Err("Unknown window origin.".into()) }
}
fn update_registry_override() -> Option<String> {
    #[cfg(feature = "update-smoke")]
    { let value = std::env::var("APC_UPDATE_REGISTRY").ok()?; let url = Url::parse(&value).ok()?; if url.scheme() != "http" || !matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "::1")) || url.port().is_none() { return None; } return Some(value); }
    #[cfg(not(feature = "update-smoke"))]
    { None }
}
fn update_worker_command(command: &str, args: &[String]) -> Result<(), String> {
    let root = update_state_root()?; let (package, _) = update_engine_path()?;
    let node = std::env::var_os("PROTOCOLIS_NODE").unwrap_or_else(|| "node".into());
    let mut child = Command::new(node); child.arg(package.join("src/apc-update-worker.mjs")).arg(command).args(args).arg("--state").arg(root.join("update-worker"));
    if let Some(registry) = update_registry_override() { child.arg("--registry").arg(registry); }
    child.spawn().map_err(|e| e.to_string())?; Ok(())
}
#[tauri::command]
fn update_state(window: tauri::WebviewWindow, state: tauri::State<'_, Arc<Shared>>) -> Result<serde_json::Value, String> { update_authorized(&window, &state)?; let root = update_state_root()?; Ok(json!({"status":read_bounded_json(&root.join("update-worker/status.json")),"progress":read_bounded_json(&root.join("update-worker/progress.json"))})) }
#[tauri::command]
fn update_check(window: tauri::WebviewWindow, state: tauri::State<'_, Arc<Shared>>) -> Result<serde_json::Value, String> {
    update_authorized(&window, &state)?; let root = update_state_root()?; let marker = root.join("update-worker/check-started"); fs::create_dir_all(root.join("update-worker")).map_err(|e| e.to_string())?; let stale = fs::metadata(&marker).ok().and_then(|meta| meta.modified().ok()).and_then(|at| at.elapsed().ok()).is_some_and(|age| age > std::time::Duration::from_secs(300)); if stale { let _ = fs::remove_file(&marker); } if fs::OpenOptions::new().write(true).create_new(true).open(&marker).is_err() { return Ok(json!({"started":false})); } let (package, _) = update_engine_path()?; let manifest = read_bounded_json(&package.join("package.json")).ok_or("The engine manifest is unavailable.")?; let current = manifest.get("version").and_then(|v| v.as_str()).ok_or("The engine version is unavailable.")?; if let Err(error) = update_worker_command("check", &["--current".into(), current.into()]) { let _ = fs::remove_file(marker); return Err(error); } Ok(json!({"started":true,"startedAt":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis()}))
}
#[tauri::command]
fn update_start(window: tauri::WebviewWindow, state: tauri::State<'_, Arc<Shared>>, version: String) -> Result<serde_json::Value, String> { update_authorized(&window, &state)?; let root = update_state_root()?; let _ = fs::remove_file(root.join("update-worker/progress.json")); update_worker_command("stage", &[version])?; Ok(json!({"ok":true})) }
#[tauri::command]
fn update_cancel(window: tauri::WebviewWindow, state: tauri::State<'_, Arc<Shared>>) -> Result<serde_json::Value, String> { update_authorized(&window, &state)?; let root = update_state_root()?; fs::create_dir_all(root.join("update-worker")).map_err(|e| e.to_string())?; fs::write(root.join("update-worker/cancel"), b"cancel\n").map_err(|e| e.to_string())?; Ok(json!({"ok":true})) }
#[tauri::command]
fn update_defer(window: tauri::WebviewWindow, state: tauri::State<'_, Arc<Shared>>, version: Option<String>) -> Result<serde_json::Value, String> { update_authorized(&window, &state)?; let root = update_state_root()?; let file = root.join("update-worker/status.json"); let mut status = read_bounded_json(&file).unwrap_or_else(|| json!({})); if let Some(object) = status.as_object_mut() { object.insert("eligible".into(), json!(false)); object.insert("reason".into(), json!("later")); if let Some(version) = version { object.insert("latest".into(), json!(version)); } object.insert("laterUntil".into(), json!(chrono_like_week_from_now())); fs::create_dir_all(root.join("update-worker")).map_err(|e| e.to_string())?; fs::write(file, serde_json::to_vec(&status).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?; } Ok(status) }
fn chrono_like_week_from_now() -> u64 { (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis() as u64).saturating_add(7 * 24 * 60 * 60 * 1000) }
fn update_staged_package(root: &std::path::Path, staging_value: &str, package_value: &str) -> Result<(PathBuf, PathBuf), String> {
    let staging_root = fs::canonicalize(root.join("update-worker/staging")).map_err(|_| "The staged update is unavailable.")?;
    let staging_dir = fs::canonicalize(staging_value).map_err(|_| "The staged update is unavailable.")?;
    if staging_dir.parent() != Some(staging_root.as_path()) { return Err("The staged update is outside the state-owned staging folder.".into()); }
    let package = fs::canonicalize(package_value).map_err(|_| "The staged update is unavailable.")?;
    if !package.starts_with(&staging_dir) { return Err("The staged package is outside its state-owned staging folder.".into()); }
    Ok((staging_dir, package))
}
#[tauri::command]
fn update_finish(window: tauri::WebviewWindow, state: tauri::State<'_, Arc<Shared>>) -> Result<serde_json::Value, String> {
    update_authorized(&window, &state)?; let root = update_state_root()?; let ready_file = root.join("update-worker/ready.json"); let _ = fs::remove_file(&ready_file); let (package, apc) = update_engine_path()?; let node = std::env::var_os("PROTOCOLIS_NODE").unwrap_or_else(|| "node".into()); let output = Command::new(node.clone()).arg(package.join("src/apc-update-worker.mjs")).arg("ready").arg("--state").arg(root.join("update-worker")).output().map_err(|_| "Could not inspect open sessions; the update was not started.")?; let ready = parse_update_ready(output.status.success(), &output.stdout)?; if ready.get("ready") != Some(&json!(true)) { return Err("Close named sessions before updating.".into()); }
    let progress = read_bounded_json(&root.join("update-worker/progress.json")).ok_or("The staged update is unavailable.")?; let staging_value = progress.get("stagingDir").and_then(|v| v.as_str()).ok_or("The staged update is unavailable.")?; let package_value = progress.get("packageDir").and_then(|v| v.as_str()).unwrap_or(staging_value); let (staging_dir, staged) = update_staged_package(&root, staging_value, package_value)?; let worker = package.join("tools/update/helper.mjs"); let input = root.join("update-worker/helper-input.json"); let value = json!({"livePackage":package,"stagedPackage":staged,"backupPackage":format!("{}.backup",package.display()),"stateDir":root.join("update-worker"),"stagingDir":staging_dir,"version":progress.get("version").cloned().unwrap_or(json!("")),"node":std::env::var("PROTOCOLIS_NODE").unwrap_or_else(|_| "node".into()),"startCommand":[std::env::var("PROTOCOLIS_NODE").unwrap_or_else(|_| "node".into()),apc,"desktop"],"pid":std::process::id()}); fs::write(&input, serde_json::to_vec(&value).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?; Command::new(node).arg(worker).arg(input).spawn().map_err(|e| e.to_string())?; window.app_handle().exit(0); Ok(json!({"ok":true,"restarting":true}))
}
fn read_bounded_json(path: &std::path::Path) -> Option<serde_json::Value> { fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()) }
fn signal_update_ready() { let Some(file) = std::env::var_os("PROTOCOLIS_UPDATE_READY_FILE").map(PathBuf::from) else { return; }; let version = std::env::var_os("PROTOCOLIS_APC").and_then(|entry| PathBuf::from(entry).parent().map(|src| src.join("../package.json"))).and_then(|manifest| fs::read(manifest).ok()).and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok()).and_then(|manifest| manifest.get("version").and_then(|value| value.as_str()).map(String::from)).unwrap_or_default(); let payload = json!({"ready":true,"version":version,"pid":std::process::id()}); let tmp = file.with_extension(format!("tmp-{}", std::process::id())); if fs::create_dir_all(file.parent().unwrap_or(std::path::Path::new("."))).is_ok() && fs::write(&tmp, serde_json::to_vec(&payload).unwrap_or_default()).is_ok() { let _ = fs::rename(tmp, file); } }
fn parse_update_ready(success: bool, bytes: &[u8]) -> Result<serde_json::Value, String> { if !success { return Err("Could not inspect open sessions; the update was not started. Check the Sessions view and try again.".into()); } serde_json::from_slice(bytes).map_err(|_| "Could not inspect open sessions; the update was not started. Check the Sessions view and try again.".into()) }

struct Running {
    child: Child,
    apc: Apc,
    port: u16,
    parser: StartupParser,
    ready: bool,
    started: Instant,
}

/// "Show in Finder" for the vault line. The engine opens no windows (the challenge view is the
/// only opener there), so the desktop shell does it, for a checked vault path only.
#[tauri::command]
fn reveal_vault(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<Shared>>,
    path: String,
) -> Result<(), String> {
    if !valid_ack_source(
        window.label(),
        &window.url().map_err(|_| "Missing viewer URL.")?,
        state.origin.lock().unwrap().as_ref(),
    ) {
        return Err("Vault reveal is only available in the attached viewer.".into());
    }
    let path = PathBuf::from(path);
    core::revealable_vault(&path, |p| p.is_file())?;
    process::reveal(&path)
}

#[tauri::command]
fn close_ready(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<Shared>>,
    request_id: String,
    ok: bool,
) -> Result<(), String> {
    let url = window.url().map_err(|_| "Could not identify the viewer.")?;
    if !valid_ack_source(window.label(), &url, state.origin.lock().unwrap().as_ref())
        || request_id.len() > 64
    {
        return Err("Close acknowledgement is not from the active viewer.".into());
    }
    state
        .tx
        .send(Event::CloseReady(request_id, ok))
        .map_err(|_| "The close coordinator is unavailable.".into())
}

/// Only the active viewer may mirror its two non-sensitive appearance preferences.
#[tauri::command]
fn remember_theme(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<Shared>>,
    theme: String,
    auto_switch_theme: bool,
) -> Result<(), String> {
    let url = window.url().map_err(|_| "Could not identify the viewer.")?;
    if !valid_ack_source(window.label(), &url, state.origin.lock().unwrap().as_ref()) {
        return Err("Appearance preference is not from the active viewer.".into());
    }
    let preference = Appearance::checked(theme, auto_switch_theme)?;
    let mut saved = state.appearance.lock().unwrap();
    if let Some(file) = saved.0.as_deref() {
        appearance::save(file, &preference)?;
    }
    saved.1 = preference;
    let dark = window
        .theme()
        .is_ok_and(|theme| theme == tauri::Theme::Dark);
    let _ = window.set_background_color(Some(
        saved
            .1
            .background(dark, state.look.lock().unwrap().as_ref()),
    ));
    Ok(())
}

/// Only the active viewer page may read or change its own interface preferences. The store keeps
/// the listed keys only and checks every value; see prefs.rs.
#[tauri::command]
fn remember_preferences(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Arc<Shared>>,
    action: String,
    key: Option<String>,
    value: Option<String>,
) -> Result<serde_json::Value, String> {
    let url = window.url().map_err(|_| "Could not identify the viewer.")?;
    if !valid_ack_source(window.label(), &url, state.origin.lock().unwrap().as_ref()) {
        return Err("Preferences are not from the active viewer.".into());
    }
    let mut store = state.prefs.lock().unwrap();
    match (action.as_str(), key, value) {
        ("read", None, None) => Ok(store.read()),
        ("write", Some(key), Some(value)) => {
            store.write(&key, &value).map(|()| serde_json::Value::Null)
        }
        _ => Err("Unknown preferences request.".into()),
    }
}

/// The desktop's colours without glass: a see-through window is drawn blank by WebKitGTK's software path, which main()
/// chooses.
fn solid(look: Option<system_look::Look>) -> Option<system_look::Look> {
    look.map(|mut look| {
        look.glass = None;
        look
    })
}

fn show_close_blocked(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.eval(include_str!("close-blocked.js"));
    }
}

fn splash() -> Url {
    #[cfg(windows)]
    let value = "http://tauri.localhost/index.html";
    #[cfg(not(windows))]
    let value = "tauri://localhost/index.html";
    Url::parse(value).expect("static splash URL")
}

fn show_error(app: &tauri::AppHandle, shared: &Shared, message: &str) {
    *shared.origin.lock().unwrap() = None;
    shared.failed.store(true, Ordering::SeqCst);
    let encoded: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("error", &redact(message))
        .finish();
    let mut url = splash();
    url.set_fragment(Some(&encoded));
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.navigate(url);
    }
}

fn launch(
    app: &tauri::AppHandle,
    shared: &Shared,
    bridge: &std::path::Path,
    config: &std::path::Path,
    generation: u64,
    decision: Option<Box<terms::Review>>,
) -> Result<Option<Running>, String> {
    let preferred = viewer_port(std::env::var("PROTOCOLIS_PORT").ok().as_deref(), false);
    let Some((engine, _)) =
        terms::authorize(app, shared, preferred, Some(config), generation, decision)?
    else {
        return Ok(None);
    };
    let port = process::usable_port(preferred);
    let (mut child, apc) = process::spawn(app, bridge, engine, port)?;
    process::pipe(
        child.stdout.take().unwrap(),
        generation,
        false,
        shared.tx.clone(),
    );
    process::pipe(
        child.stderr.take().unwrap(),
        generation,
        true,
        shared.tx.clone(),
    );
    Ok(Some(Running {
        child,
        apc,
        port,
        parser: StartupParser::default(),
        ready: false,
        started: Instant::now(),
    }))
}

fn controller(
    app: tauri::AppHandle,
    shared: Arc<Shared>,
    bridge: PathBuf,
    config: PathBuf,
    rx: mpsc::Receiver<Event>,
) {
    let mut running: Option<Running> = None;
    let mut generation = 0;
    let mut close = CloseGate::default();
    // What the pending save is for: hiding the window, or leaving. A Quit asked for while hiding follows it.
    let mut hiding = false;
    let mut quit_next = false;
    let clock = Instant::now();
    let now = || clock.elapsed().as_millis() as u64;
    let _ = shared.tx.send(Event::Start);
    loop {
        let mut failure = None;
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(event @ (Event::Start | Event::TermsAgreed(_))) if running.is_none() => {
                let decision = match event {
                    Event::TermsAgreed(review) if review.generation == generation => Some(review),
                    Event::TermsAgreed(_) => continue,
                    _ => None,
                };
                generation += 1;
                shared.failed.store(false, Ordering::SeqCst);
                match launch(&app, &shared, &bridge, &config, generation, decision) {
                    Ok(child) => running = child,
                    Err(error) => failure = Some(error),
                }
            }
            Ok(Event::Line(id, false, line)) if id == generation => {
                if let Some(run) = running.as_mut().filter(|run| !run.ready) {
                    match run.parser.line(&line) {
                        Ok(Some(address))
                            if run.port == 0 || address.origin.port() == Some(run.port) =>
                        {
                            *shared.origin.lock().unwrap() = Some(address.origin);
                            run.ready = true;
                            if run.apc.chosen {
                                let _ = process::remember_apc(&config, &run.apc.path);
                            }
                            #[allow(unused_mut)]
                            let mut url = address.open;
                            #[cfg(target_os = "macos")]
                            url.set_query(Some("shell=mac-overlay"));
                            if !app
                                .get_webview_window("main")
                                .is_some_and(|window| window.navigate(url).is_ok())
                            {
                                failure = Some("Could not load the viewer in the window.".into());
                            }
                        }
                        Ok(Some(_)) => {
                            failure = Some("The viewer opened on an unexpected port.".into())
                        }
                        Err(error) => failure = Some(error),
                        Ok(None) => {}
                    }
                }
            }
            // Closing the window on Linux keeps the app, its viewer and an open vault running behind it; auto-lock
            // still applies. The next launch shows the same window. Before the viewer is up, closing leaves.
            Ok(Event::Hide) => {
                let window = app.get_webview_window("main");
                let up = running.as_ref().is_some_and(|run| run.ready)
                    && window
                        .as_ref()
                        .is_some_and(|w| w.url().is_ok_and(|url| !splash_url(&url)));
                if !up {
                    let _ = shared.tx.send(Event::Quit);
                } else if let Some(id) = close.begin(now()) {
                    hiding = true;
                    let script = include_str!("prepare-hide.js").replace(
                        "__PROTOCOLIS_CLOSE_REQUEST__",
                        &serde_json::to_string(&id).unwrap(),
                    );
                    if !window.is_some_and(|w| w.eval(script).is_ok()) {
                        close.cancel();
                        show_close_blocked(&app);
                    }
                }
            }
            Ok(Event::Quit) => {
                if running.as_ref().is_none_or(|run| !run.ready) {
                    break;
                }
                if hiding && close.waiting() {
                    quit_next = true;
                    continue;
                }
                if let Some(id) = close.begin(now()) {
                    hiding = false;
                    let script = include_str!("prepare-close.js").replace(
                        "__PROTOCOLIS_CLOSE_REQUEST__",
                        &serde_json::to_string(&id).unwrap(),
                    );
                    if !app
                        .get_webview_window("main")
                        .is_some_and(|window| window.eval(script).is_ok())
                    {
                        close.acknowledge(&id, false, now());
                        show_close_blocked(&app);
                    }
                }
            }
            Ok(Event::CloseReady(id, ok)) => match close.acknowledge(&id, ok, now()) {
                CloseResult::Finish if hiding => {
                    if std::mem::take(&mut quit_next) {
                        let _ = shared.tx.send(Event::Quit);
                    } else if let Some(window) = app.get_webview_window("main") {
                        let _ = window.hide();
                    }
                }
                CloseResult::Finish => break,
                CloseResult::KeepOpen => {
                    quit_next = false;
                    show_close_blocked(&app);
                }
                CloseResult::Ignored => {}
            },
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            _ => {}
        }
        if close.expire(now()) {
            quit_next = false;
            show_close_blocked(&app);
        }
        if let Some(run) = running.as_mut() {
            if !matches!(run.child.try_wait(), Ok(None)) {
                failure = Some(
                    "The local viewer stopped. Check the engine installation and retry.".into(),
                );
            } else if !run.ready && run.started.elapsed() > Duration::from_secs(30) {
                failure = Some("The local viewer did not start within 30 seconds.".into());
            }
        }
        if let Some(error) = failure {
            close.cancel();
            if let Some(mut run) = running.take() {
                process::stop(&mut run.child);
            }
            show_error(&app, &shared, &error);
        }
    }
    shared.finishing.store(true, Ordering::SeqCst);
    if let Some(mut run) = running {
        process::stop(&mut run.child);
    }
    app.exit(0);
}

const MAIN_WINDOW_MIN_INNER_SIZE: (f64, f64) = (480.0, 420.0);
fn main() {
    #[cfg(target_os = "linux")]
    {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
            std::process::exit(1);
        }
        if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_none() {
            std::env::set_var("WEBKIT_DISABLE_DMABUF_RENDERER", "1");
        }
    }
    let (tx, rx) = mpsc::channel();
    let shared = Arc::new(Shared {
        origin: Mutex::new(None),
        review: Mutex::new(None),
        appearance: Mutex::new((None, Appearance::default())),
        look: Mutex::new(None),
        prefs: Mutex::new(prefs::Store::memory(prefs::LOCAL_KEYS)),
        failed: AtomicBool::new(false),
        finishing: AtomicBool::new(false),
        tx,
    });
    let setup_state = shared.clone();
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize(); let _ = window.show(); let _ = window.set_focus();
            }
        }))
        .manage(shared.clone())
        .invoke_handler(tauri::generate_handler![frame::desktop_frame,terms::desktop_terms,reveal_vault,close_ready,remember_theme,remember_preferences,update_state,update_check,update_start,update_cancel,update_defer,update_finish])
        .setup(move |app| {
            #[cfg(target_os = "linux")]
            system_look::repair_text_size();
            let look = solid(system_look::read());
            *setup_state.look.lock().unwrap() = look.clone();
            let config = app.path().app_config_dir()?;
            let appearance_file = appearance::settings_file(false, None, Some(config.clone()));
            let preference = appearance::load(appearance_file.as_deref());
            *setup_state.appearance.lock().unwrap() = (appearance_file, preference.clone());
            *setup_state.prefs.lock().unwrap() = prefs::Store::open(config.join(prefs::FILE_NAME), prefs::LOCAL_KEYS, None);
            let preferences_script = setup_state.prefs.lock().unwrap().script();
            let navigation_state = setup_state.clone();
            let new_window_state = setup_state.clone();
            let new_window_app = app.handle().clone();
            let page_state = setup_state.clone();
            let mut window =
                WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                    .title("Protocolis")
                    .inner_size(1360.0, 820.0)
                    .min_inner_size(MAIN_WINDOW_MIN_INNER_SIZE.0, MAIN_WINDOW_MIN_INNER_SIZE.1)
                    // Resolve the OS appearance before revealing the native window.
                    .visible(false)
                    .focused(false)
                    .background_color(preference.background(false, look.as_ref()))
                    .initialization_script(preference.script())
                    .initialization_script(system_look::script(look.as_ref()))
                    .initialization_script(preferences_script)
                    .initialization_script("if (location.protocol === 'http:' && location.hostname === '127.0.0.1') window.__protocolisWindowLifecycle=1;")
                    .devtools(false)
                    // Tauri's own drag-drop handler answers every drag as handled, so the webview never sees
                    // a drop and the page's drag and drop (an entry onto a folder or the trash) dies silently.
                    // The app has no use for Tauri's drag events; the page handles its own, files included.
                    .disable_drag_drop_handler()
                    .on_navigation(move |url| {
                        if url.scheme() == "protocolis" {
                            if url.host_str() == Some("retry") && navigation_state.failed.load(Ordering::SeqCst) {
                                let _ = navigation_state.tx.send(Event::Start);
                            }
                            return false;
                        }
                        if splash_url(url) && navigation_state.origin.lock().unwrap().is_none() {
                            return true;
                        }
                        if same_viewer(url, navigation_state.origin.lock().unwrap().as_ref()) {
                            return true;
                        }
                        if external_link(url) && url.fragment().is_none_or(|f| !f.contains("token=")) {
                            let _ = process::open_external(url);
                        }
                        false
                    })
                    .on_new_window(move |url, _| {
                        if (splash_url(&url) && new_window_state.origin.lock().unwrap().is_none())
                            || same_viewer(&url, new_window_state.origin.lock().unwrap().as_ref())
                        {
                            if let Some(window) = new_window_app.get_webview_window("main") {
                                let _ = window.navigate(url);
                            }
                        } else if external_link(&url) && url.fragment().is_none_or(|f| !f.contains("token=")) {
                            let _ = process::open_external(&url);
                        }
                        NewWindowResponse::Deny
                    })
                    .on_download(|_, _| false)
                    .on_page_load(move |window, payload| {
                        // The start-up scripts are as old as the window. A page loaded later gets today's colours.
                        if matches!(payload.event(), PageLoadEvent::Finished) {
                            let look = system_look::script(page_state.look.lock().unwrap().as_ref());
                            let _ = window.eval(look + "window.dispatchEvent(new Event('protocolis-system-look'));");
                        }
                        if matches!(payload.event(), PageLoadEvent::Finished)
                            && same_viewer(payload.url(), page_state.origin.lock().unwrap().as_ref())
                        { signal_update_ready(); }
                        #[cfg(feature = "update-smoke")]
                        if matches!(payload.event(), PageLoadEvent::Finished)
                            && same_viewer(payload.url(), page_state.origin.lock().unwrap().as_ref())
                            && std::env::var("APC_UPDATE_SMOKE").ok().as_deref() == Some("1")
                        {
                            let mode = std::env::var("APC_UPDATE_SMOKE_MODE").unwrap_or_else(|_| "success".into());
                            let _ = window.eval(format!("window.__APC_UPDATE_SMOKE_MODE__ = {};", serde_json::to_string(&mode).unwrap_or_else(|_| "\"success\"".into())));
                            let _ = window.eval(include_str!("update-smoke.js"));
                        }
                        if matches!(payload.event(), PageLoadEvent::Finished)
                            && splash_url(payload.url())
                        {
                            // Retry/error pages use a preference changed during this launch too.
                            let script = page_state.appearance.lock().unwrap().1.script()
                                + "window.__protocolisApplyAppearance?.();";
                            let _ = window.eval(script);
                        }
                    });
            #[cfg(not(target_os = "macos"))]
            {
                window = window.decorations(false).initialization_script(frame::SCRIPT);
            }
            #[cfg(target_os = "macos")]
            {
                window = window
                    .title_bar_style(tauri::TitleBarStyle::Overlay)
                    .hidden_title(true);
            }
            let window = window.build()?;
            #[cfg(target_os = "macos")]
            frame::install_hover_buttons(&window)?;
            #[cfg(target_os = "linux")]
            {
                let (send, configured) = mpsc::channel();
                window.with_webview(move |view| {
                    use webkit2gtk::{CacheModel, WebContextExt, WebViewExt};
                    if let Some(context) = view.inner().context() {
                        context.set_cache_model(CacheModel::DocumentViewer);
                        let _ = send.send(context.cache_model());
                    }
                })?;
                // Setup runs on the native UI thread, where with_webview runs inline.
                if configured.try_recv() != Ok(webkit2gtk::CacheModel::DocumentViewer) {
                    return Err("Could not disable the desktop viewer resource cache.".into());
                }
            }
            let dark = window.theme().is_ok_and(|theme| theme == tauri::Theme::Dark);
            window.set_background_color(Some(preference.background(dark, look.as_ref())))?;
            #[cfg(target_os = "linux")]
            {
                let (state, window) = (setup_state.clone(), window.clone());
                system_look::watch(move |look| {
                    let look = solid(look);
                    if *state.look.lock().unwrap() == look {
                        return;
                    }
                    let _ = window.eval(
                        system_look::script(look.as_ref())
                            + "window.__protocolisApplyAppearance?.();window.dispatchEvent(new Event('protocolis-system-look'));",
                    );
                    let dark = window.theme().is_ok_and(|theme| theme == tauri::Theme::Dark);
                    let color = state.appearance.lock().unwrap().1.background(dark, look.as_ref());
                    let _ = window.set_background_color(Some(color));
                    *state.look.lock().unwrap() = look;
                });
            }
            window.show()?;
            window.set_focus()?;
            let bridge = app.path().resolve(
                "resources/viewer-bridge.cjs",
                tauri::path::BaseDirectory::Resource,
            )?;

            // The portable Linux archive has resources beside the executable, while
            // a system installation uses Tauri's normal resource directory.
            #[cfg(target_os = "linux")]
            let bridge = {
                let sibling = std::env::current_exe()?.with_file_name("resources").join("viewer-bridge.cjs");
                if sibling.is_file() { sibling } else { bridge }
            };
            if std::fs::read(&bridge)? != include_bytes!("../resources/viewer-bridge.cjs").as_slice() {
                return Err("The viewer adapter does not match this build of Protocolis.".into());
            }
            let handle = app.handle().clone();
            thread::spawn(move || controller(handle,setup_state,bridge,config.join("engine.json"),rx));
            Ok(())
        })
        .build(tauri::generate_context!()).expect("Could not initialize Protocolis");
    app.run(move |_, event| match event {
        RunEvent::WindowEvent {
            event: tauri::WindowEvent::CloseRequested { api, .. },
            ..
        } if !shared.finishing.load(Ordering::SeqCst) => {
            api.prevent_close();
            let _ = shared.tx.send(if cfg!(target_os = "linux") {
                Event::Hide
            } else {
                Event::Quit
            });
        }
        RunEvent::ExitRequested { api, .. } if !shared.finishing.load(Ordering::SeqCst) => {
            api.prevent_exit();
            let _ = shared.tx.send(Event::Quit);
        }
        _ => {}
    });
}
