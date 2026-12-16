//! The page's interface preferences, kept in the app's own file.
//!
//! The page stores them in WebView localStorage, which belongs to one origin, port included. The local viewer's port
//! changes at every launch, so each launch began with none. Here they are kept natively, beside `theme.json`, and
//! handed to the page by `preferences.js`. Only the listed keys are kept, each checked: the settings object holds
//! known setting names with plain values. Nothing from a session, a viewer token or a vault is read or written.
//! Existing files with the retired layout preference are read and saved without that choice.
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
};

pub const APP_SETTINGS: &str = "appSettings";
/// The retired layout choice. Never kept, never given to the page, never taken from an earlier store.
pub const RETIRED_LAYOUT: &str = "protocolis.developer.layout";
/// Keep the shared interface's settings, and nothing else.
pub const LOCAL_KEYS: &[&str] = &[APP_SETTINGS];
pub const FILE_NAME: &str = "preferences.json";

/// The setting names of the shared interface (apps/protocolis-ui, const/default-app-settings.ts). A name not listed
/// here is not kept.
pub const SETTING_FIELDS: [&str; 71] = [
    "theme",
    "autoSwitchTheme",
    "locale",
    "expandGroups",
    "listViewWidth",
    "menuViewWidth",
    "tagsViewHeight",
    "autoUpdate",
    "clipboardSeconds",
    "autoSave",
    "autoSaveInterval",
    "rememberKeyFiles",
    "idleMinutes",
    "minimizeOnClose",
    "minimizeOnFieldCopy",
    "tableView",
    "colorfulIcons",
    "tagStyle",
    "useMarkdown",
    "directAutotype",
    "autoTypeTitleFilterEnabled",
    "titlebarStyle",
    "lockOnMinimize",
    "lockOnCopy",
    "lockOnAutoType",
    "lockOnOsLock",
    "helpTipCopyShown",
    "templateHelpShown",
    "skipOpenLocalWarn",
    "hideEmptyFields",
    "skipHttpsWarning",
    "demoOpened",
    "fontSize",
    "tableViewColumns",
    "generatorPresets",
    "generatorHidePassword",
    "cacheConfigSettings",
    "allowIframes",
    "useGroupIconForEntries",
    "largeListIcons",
    "showFavicons",
    "enableUsb",
    "fieldLabelDblClickAutoType",
    "auditPasswords",
    "auditPasswordEntropy",
    "excludePinsFromAudit",
    "checkPasswordsOnHIBP",
    "auditPasswordAge",
    "deviceOwnerAuth",
    "deviceOwnerAuthTimeoutMinutes",
    "disableOfflineStorage",
    "shortLivedStorageToken",
    "extensionFocusIfLocked",
    "extensionFocusIfEmpty",
    "canOpen",
    "canOpenDemo",
    "canOpenSettings",
    "canCreate",
    "canImportXml",
    "canImportCsv",
    "canRemoveLatest",
    "canExportXml",
    "canExportHtml",
    "canSaveTo",
    "canOpenStorage",
    "canOpenGenerator",
    "webdav",
    "webdavSaveMethod",
    "webdavStatReload",
    "saveVerify",
    "faviconSize",
];

const MAX_SETTINGS: usize = 32 * 1024;
const MAX_FILE: u64 = 64 * 1024;
const MAX_TEXT: usize = 512;
const MAX_PRESETS: usize = 8 * 1024;

fn plain(field: &str, value: &serde_json::Value) -> bool {
    use serde_json::Value;
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => true,
        Value::String(text) => text.len() <= MAX_TEXT,
        Value::Array(items) if field == "tableViewColumns" => {
            items.len() <= 64
                && items
                    .iter()
                    .all(|item| item.as_str().is_some_and(|text| text.len() <= 128))
        }
        _ if field == "generatorPresets" => value.to_string().len() <= MAX_PRESETS,
        _ => false,
    }
}

/// The value as it may be kept and given back to the page, or `None` when it is not a preference in the right form.
/// Unknown setting names and values that are not plain are dropped from the settings object, the rest is kept.
pub fn checked(key: &str, value: &str) -> Option<String> {
    match key {
        APP_SETTINGS => {
            if value.len() > MAX_SETTINGS {
                return None;
            }
            let serde_json::Value::Object(fields) = serde_json::from_str(value).ok()? else {
                return None;
            };
            let kept: serde_json::Map<String, serde_json::Value> = fields
                .into_iter()
                .filter(|(field, value)| {
                    SETTING_FIELDS.contains(&field.as_str()) && plain(field, value)
                })
                .collect();
            Some(serde_json::Value::Object(kept).to_string())
        }
        _ => None,
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Body {
    version: u32,
    #[serde(default)]
    values: BTreeMap<String, serde_json::Value>,
}

pub struct Store {
    file: Option<PathBuf>,
    keys: &'static [&'static str],
    values: BTreeMap<String, String>,
    launch: String,
}

impl Store {
    /// Kept for this run only. Smoke runs use it: a test never reads or writes a person's own preferences.
    pub fn memory(keys: &'static [&'static str]) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos());
        Self {
            file: None,
            keys,
            values: BTreeMap::new(),
            launch: format!("{}-{nanos}", std::process::id()),
        }
    }

    /// The edition's preferences file. When there is none yet, the choices of the newest earlier launch are taken
    /// once from the WebView's own per-port stores under `stores` (Linux), and the file is written so that no later
    /// launch looks there again.
    pub fn open(file: PathBuf, keys: &'static [&'static str], stores: Option<&Path>) -> Self {
        let mut store = Self::memory(keys);
        match std::fs::symlink_metadata(&file) {
            Ok(_) => {
                let (values, rewrite) = load(&file, keys);
                store.values = values;
                // A file from before Classic was retired: written again at once, without the retired key.
                if rewrite {
                    store.file = Some(file);
                    let _ = store.save();
                    return store;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                #[cfg(target_os = "linux")]
                {
                    if let (Some(stores), Some(folder)) = (stores, file.parent()) {
                        store.values = earlier::newest(stores, keys, folder);
                    }
                }
                let _ = stores;
                store.file = Some(file);
                let _ = store.save();
                return store;
            }
            Err(_) => {}
        }
        store.file = Some(file);
        store
    }

    /// `preferences.js` with this launch's values, for the window's initialization script.
    pub fn script(&self) -> String {
        let seed =
            serde_json::json!({ "launch": self.launch, "keys": self.keys, "values": self.values });
        include_str!("preferences.js").replace("__PROTOCOLIS_PREFERENCES__", &seed.to_string())
    }

    pub fn read(&self) -> serde_json::Value {
        serde_json::json!(self.values)
    }

    pub fn write(&mut self, key: &str, value: &str) -> Result<(), String> {
        if !self.keys.contains(&key) {
            return Err("Not a preference of this app.".into());
        }
        let value = checked(key, value).ok_or("Not a preference in the expected form.")?;
        if self.values.get(key) == Some(&value) {
            return Ok(());
        }
        self.values.insert(key.to_string(), value);
        self.save()
    }

    /// The single instance serializes saves. The complete file is written, then put in place.
    fn save(&self) -> Result<(), String> {
        let Some(file) = self.file.as_deref() else {
            return Ok(());
        };
        let folder = file.parent().ok_or("No preferences folder.")?;
        std::fs::create_dir_all(folder).map_err(|_| "Could not create the preferences folder.")?;
        let values = self
            .values
            .iter()
            .map(|(key, value)| {
                let value = match key.as_str() {
                    APP_SETTINGS => serde_json::from_str(value).unwrap_or(serde_json::Value::Null),
                    _ => serde_json::Value::String(value.clone()),
                };
                (key.clone(), value)
            })
            .collect();
        let body = serde_json::to_vec_pretty(&Body { version: 1, values })
            .map_err(|_| "Could not encode the preferences.")?;
        let temp = folder.join(format!(".{FILE_NAME}.{}", std::process::id()));
        write_private(&temp, &body).map_err(|_| "Could not write the preferences.")?;
        std::fs::rename(&temp, file).map_err(|_| {
            let _ = std::fs::remove_file(&temp);
            "Could not replace the preferences.".into()
        })
    }
}

fn write_private(file: &Path, body: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut out = options.open(file)?;
    out.write_all(body)?;
    out.sync_all()
}

/// The kept values, and whether the file holds the retired layout key and must be written again without it.
/// A file that cannot be read as this format holds no preferences; it is replaced at the next change.
fn load(file: &Path, keys: &[&str]) -> (BTreeMap<String, String>, bool) {
    let read = || -> Option<Body> {
        let mut text = String::new();
        std::fs::File::open(file)
            .ok()?
            .take(MAX_FILE + 1)
            .read_to_string(&mut text)
            .ok()?;
        if text.len() as u64 > MAX_FILE {
            return None;
        }
        serde_json::from_str(&text).ok()
    };
    let Some(body) = read().filter(|body| body.version == 1) else {
        return (BTreeMap::new(), false);
    };
    let rewrite = body.values.contains_key(RETIRED_LAYOUT);
    let values = body
        .values
        .into_iter()
        .filter(|(key, _)| keys.contains(&key.as_str()))
        .filter_map(|(key, value)| {
            let text = match &value {
                serde_json::Value::String(text) => text.clone(),
                other => other.to_string(),
            };
            checked(&key, &text).map(|value| (key, value))
        })
        .collect();
    (values, rewrite)
}

/// The WebView's own stores from earlier launches: one SQLite file per origin, `http_127.0.0.1_<port>.localstorage`,
/// with a table `ItemTable(key TEXT, value BLOB)` whose values are UTF-16 text. Read once, never changed: each
/// candidate is copied into a private folder and read there.
#[cfg(target_os = "linux")]
mod earlier {
    use super::checked;
    use std::{
        collections::BTreeMap,
        ffi::{c_char, c_int, c_void, CString},
        os::unix::ffi::OsStrExt,
        path::{Path, PathBuf},
        time::SystemTime,
    };

    const MAX_STORE: u64 = 8 * 1024 * 1024;
    const MAX_CANDIDATES: usize = 64;
    const MAX_ROWS: usize = 4096;

    #[repr(C)]
    struct Db {
        _opaque: [u8; 0],
    }
    #[repr(C)]
    struct Statement {
        _opaque: [u8; 0],
    }

    // The system's SQLite, which the WebView itself uses and every package of this app carries.
    #[link(name = "sqlite3")]
    extern "C" {
        fn sqlite3_open_v2(
            file: *const c_char,
            db: *mut *mut Db,
            flags: c_int,
            vfs: *const c_char,
        ) -> c_int;
        fn sqlite3_close(db: *mut Db) -> c_int;
        fn sqlite3_prepare_v2(
            db: *mut Db,
            sql: *const c_char,
            length: c_int,
            statement: *mut *mut Statement,
            tail: *mut *const c_char,
        ) -> c_int;
        fn sqlite3_step(statement: *mut Statement) -> c_int;
        fn sqlite3_column_text(statement: *mut Statement, column: c_int) -> *const u8;
        fn sqlite3_column_blob(statement: *mut Statement, column: c_int) -> *const c_void;
        fn sqlite3_column_bytes(statement: *mut Statement, column: c_int) -> c_int;
        fn sqlite3_finalize(statement: *mut Statement) -> c_int;
        #[cfg(test)]
        fn sqlite3_exec(
            db: *mut Db,
            sql: *const c_char,
            callback: *const c_void,
            argument: *mut c_void,
            error: *mut *mut c_char,
        ) -> c_int;
    }
    const OPEN_READWRITE: c_int = 0x2;
    #[cfg(test)]
    const OPEN_CREATE: c_int = 0x4;
    const ROW: c_int = 100;

    struct Open(*mut Db);
    impl Open {
        fn new(file: &Path, flags: c_int) -> Option<Self> {
            let name = CString::new(file.as_os_str().as_bytes()).ok()?;
            let mut db = std::ptr::null_mut();
            // SAFETY: `name` is a NUL-terminated path and `db` a valid out pointer; a failed open still returns a
            // handle that must be closed, which Drop does.
            let code = unsafe { sqlite3_open_v2(name.as_ptr(), &mut db, flags, std::ptr::null()) };
            let open = Self(db);
            (code == 0 && !open.0.is_null()).then_some(open)
        }
        #[cfg(test)]
        fn run(&self, sql: &str) -> bool {
            let sql = CString::new(sql).unwrap();
            // SAFETY: an open handle and a NUL-terminated statement; no callback and no error text are requested.
            unsafe {
                sqlite3_exec(
                    self.0,
                    sql.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                ) == 0
            }
        }
        fn items(&self) -> Option<Vec<(String, Vec<u8>)>> {
            let sql = CString::new("SELECT key, value FROM ItemTable").ok()?;
            let mut statement = std::ptr::null_mut();
            // SAFETY: an open handle, a NUL-terminated statement and a valid out pointer.
            if unsafe {
                sqlite3_prepare_v2(
                    self.0,
                    sql.as_ptr(),
                    -1,
                    &mut statement,
                    std::ptr::null_mut(),
                )
            } != 0
                || statement.is_null()
            {
                return None;
            }
            let mut rows = Vec::new();
            // SAFETY: `statement` is the prepared statement above until it is finalized below. Each column pointer is
            // read for exactly the byte count SQLite reports for it, before the next step invalidates it.
            unsafe {
                while rows.len() < MAX_ROWS && sqlite3_step(statement) == ROW {
                    let key = sqlite3_column_text(statement, 0);
                    let key_length = sqlite3_column_bytes(statement, 0);
                    if key.is_null() || key_length < 0 {
                        continue;
                    }
                    let key = String::from_utf8_lossy(std::slice::from_raw_parts(
                        key,
                        key_length as usize,
                    ))
                    .into_owned();
                    let value = sqlite3_column_blob(statement, 1);
                    let value_length = sqlite3_column_bytes(statement, 1);
                    let value = if value.is_null() || value_length <= 0 {
                        Vec::new()
                    } else {
                        std::slice::from_raw_parts(value.cast::<u8>(), value_length as usize)
                            .to_vec()
                    };
                    rows.push((key, value));
                }
                sqlite3_finalize(statement);
            }
            Some(rows)
        }
    }
    impl Drop for Open {
        fn drop(&mut self) {
            // SAFETY: the handle from sqlite3_open_v2, closed once; every statement on it was finalized.
            unsafe {
                sqlite3_close(self.0);
            }
        }
    }

    /// `http_127.0.0.1_<port>.localstorage`: a loopback viewer page of this app. The splash and any other origin
    /// have other names and are not read.
    fn viewer_store(name: &str) -> bool {
        name.strip_prefix("http_127.0.0.1_")
            .and_then(|rest| rest.strip_suffix(".localstorage"))
            .is_some_and(|port| {
                (1..=5).contains(&port.len()) && port.bytes().all(|byte| byte.is_ascii_digit())
            })
    }

    fn with_suffix(file: &Path, suffix: &str) -> PathBuf {
        let mut name = file.as_os_str().to_os_string();
        name.push(suffix);
        PathBuf::from(name)
    }

    fn modified(file: &Path) -> Option<(SystemTime, u64)> {
        let meta = std::fs::symlink_metadata(file).ok()?;
        (meta.is_file() && meta.len() <= MAX_STORE).then_some((meta.modified().ok()?, meta.len()))
    }

    fn text(value: &[u8]) -> Option<String> {
        if value.len() % 2 != 0 {
            return None;
        }
        let units: Vec<u16> = value
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16(&units).ok()
    }

    fn preferences(store: &Path, keys: &[&str], scratch: &Path) -> BTreeMap<String, String> {
        let copy = scratch.join("store");
        let read = || -> Option<BTreeMap<String, String>> {
            std::fs::copy(store, &copy).ok()?;
            let log = with_suffix(store, "-wal");
            if modified(&log).is_some() {
                std::fs::copy(&log, with_suffix(&copy, "-wal")).ok()?;
            }
            let rows = Open::new(&copy, OPEN_READWRITE)?.items()?;
            Some(
                rows.into_iter()
                    .filter(|(key, _)| keys.contains(&key.as_str()))
                    .filter_map(|(key, value)| {
                        checked(&key, &text(&value)?).map(|value| (key, value))
                    })
                    .collect(),
            )
        };
        let found = read().unwrap_or_default();
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let _ = std::fs::remove_file(with_suffix(&copy, suffix));
        }
        found
    }

    /// The preferences of the most recently used earlier viewer store that holds any.
    pub fn newest(stores: &Path, keys: &[&str], folder: &Path) -> BTreeMap<String, String> {
        let Ok(entries) = std::fs::read_dir(stores) else {
            return BTreeMap::new();
        };
        let mut candidates: Vec<(SystemTime, PathBuf)> = entries
            .flatten()
            .filter(|entry| entry.file_name().to_str().is_some_and(viewer_store))
            .filter_map(|entry| {
                let file = entry.path();
                let (changed, _) = modified(&file)?;
                // A store still in write-ahead mode has its latest changes in the log beside it.
                let log = modified(&with_suffix(&file, "-wal")).map(|(changed, _)| changed);
                Some((log.map_or(changed, |log| log.max(changed)), file))
            })
            .collect();
        candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        candidates.truncate(MAX_CANDIDATES);
        if candidates.is_empty() {
            return BTreeMap::new();
        }
        let scratch = folder.join(format!(".preferences-import-{}", std::process::id()));
        if super::private_folder(&scratch).is_err() {
            return BTreeMap::new();
        }
        let found = candidates
            .iter()
            .map(|(_, store)| preferences(store, keys, &scratch))
            .find(|found| !found.is_empty())
            .unwrap_or_default();
        let _ = std::fs::remove_dir(&scratch);
        found
    }

    #[cfg(test)]
    pub(super) fn fixture(file: &Path, rows: &[(&str, &[u8])], changed: SystemTime) {
        let db = Open::new(file, OPEN_READWRITE | OPEN_CREATE).expect("fixture store");
        assert!(db.run("CREATE TABLE ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB NOT NULL ON CONFLICT FAIL)"));
        for (key, value) in rows {
            let hex: String = value.iter().map(|byte| format!("{byte:02X}")).collect();
            assert!(db.run(&format!("INSERT INTO ItemTable VALUES ('{key}', X'{hex}')")));
        }
        drop(db);
        std::fs::File::options()
            .write(true)
            .open(file)
            .unwrap()
            .set_modified(changed)
            .unwrap();
    }
}

#[cfg(target_os = "linux")]
fn private_folder(folder: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::create_dir_all(folder.parent().unwrap_or(folder))?;
    std::fs::DirBuilder::new().mode(0o700).create(folder)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stored values with the settings object parsed, so a comparison does not depend on key order.
    fn seen(store: &Store) -> serde_json::Value {
        let mut values = store.read();
        if let Some(text) = values
            .get(APP_SETTINGS)
            .and_then(|value| value.as_str())
            .map(str::to_string)
        {
            values[APP_SETTINGS] = serde_json::from_str(&text).unwrap();
        }
        values
    }

    fn root(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "protocolis-prefs-{name}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn only_known_settings_with_plain_values_are_kept() {
        for retired in ["full", "classic", "wide"] {
            assert_eq!(
                checked(RETIRED_LAYOUT, retired),
                None,
                "the retired layout choice is not a preference"
            );
        }
        assert!(!LOCAL_KEYS.contains(&RETIRED_LAYOUT));
        assert_eq!(checked("sentinelToken", "anything"), None);
        assert_eq!(checked(APP_SETTINGS, "not JSON"), None);
        assert_eq!(checked(APP_SETTINGS, "[1,2]"), None);
        assert_eq!(
            checked(
                APP_SETTINGS,
                &format!("{{\"locale\":\"{}\"}}", "x".repeat(MAX_SETTINGS))
            ),
            None
        );
        let kept = checked(
            APP_SETTINGS,
            r#"{"fontSize":2,"expandGroups":false,"locale":"fr-FR","theme":null,"tableViewColumns":["title","user"],
                "generatorPresets":[{"name":"a","length":20}],"viewerToken":"SENTINEL","fontSizes":3,
                "listViewWidth":{"nested":true},"idleMinutes":[1],"autoUpdate":"LONG"}"#
                .replace("LONG", &"y".repeat(MAX_TEXT + 1))
                .as_str(),
        )
        .unwrap();
        let kept: serde_json::Value = serde_json::from_str(&kept).unwrap();
        assert_eq!(
            kept,
            serde_json::json!({"fontSize": 2, "expandGroups": false, "locale": "fr-FR", "theme": null,
                "tableViewColumns": ["title", "user"], "generatorPresets": [{"name": "a", "length": 20}]})
        );
        assert_eq!(
            SETTING_FIELDS
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            SETTING_FIELDS.len()
        );
    }

    #[test]
    fn changes_are_saved_whole_and_read_back_strictly() {
        let root = root("save");
        let file = root.join("config").join(FILE_NAME);
        let mut store = Store::open(file.clone(), LOCAL_KEYS, None);
        assert!(
            file.is_file(),
            "the first launch writes the file, so no later launch looks at earlier stores"
        );
        assert_eq!(store.read(), serde_json::json!({}));
        store
            .write(
                APP_SETTINGS,
                r#"{"fontSize":2,"expandGroups":false,"notASetting":1}"#,
            )
            .unwrap();
        assert!(store.write(RETIRED_LAYOUT, "full").is_err());
        assert!(store.write(RETIRED_LAYOUT, "classic").is_err());
        assert!(store.write("sentinelToken", "x").is_err());
        assert!(store.write(APP_SETTINGS, "{").is_err());
        let again = Store::open(file.clone(), LOCAL_KEYS, None);
        assert_eq!(
            seen(&again),
            serde_json::json!({"appSettings": {"expandGroups": false, "fontSize": 2}})
        );
        assert_eq!(
            seen(&Store::open(file.clone(), LOCAL_KEYS, None)),
            serde_json::json!({"appSettings": {"expandGroups": false, "fontSize": 2}})
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(
            std::fs::read_dir(file.parent().unwrap()).unwrap().count(),
            1,
            "no temporary file is left"
        );
        for malformed in [
            "not JSON".to_string(),
            r#"{"version":2,"values":{"protocolis.developer.layout":"full"}}"#.into(),
            r#"{"version":1,"values":{"protocolis.developer.layout":"full"},"vault":"data"}"#
                .into(),
            format!(
                "{{\"version\":1,\"values\":{{}},\"pad\":\"{}\"}}",
                " ".repeat(MAX_FILE as usize)
            ),
        ] {
            std::fs::write(&file, malformed).unwrap();
            assert_eq!(
                Store::open(file.clone(), LOCAL_KEYS, None).read(),
                serde_json::json!({})
            );
        }
        std::fs::write(&file, r#"{"version":1,"values":{"protocolis.developer.layout":"wide","appSettings":{"fontSize":1,"token":"x"},"sentinelToken":"x"}}"#).unwrap();
        assert_eq!(
            seen(&Store::open(file, LOCAL_KEYS, None)),
            serde_json::json!({"appSettings": {"fontSize": 1}})
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_run_without_a_file_keeps_values_in_memory_only() {
        let mut store = Store::memory(LOCAL_KEYS);
        store.write(APP_SETTINGS, r#"{"fontSize":2}"#).unwrap();
        assert_eq!(
            seen(&store),
            serde_json::json!({"appSettings": {"fontSize": 2}})
        );
    }

    /// A file that still holds the retired layout choice is read without it
    /// and written again without it at once, before any change; the other values stay.
    #[test]
    fn a_file_with_the_retired_layout_choice_is_rewritten_without_it_on_load() {
        for choice in ["classic", "full"] {
            let root = root("retired");
            let file = root.join("config").join(FILE_NAME);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            let earlier = format!(
                r#"{{"version":1,"values":{{"appSettings":{{"fontSize":1}},"protocolis.developer.layout":"{choice}"}}}}"#
            );
            std::fs::write(&file, &earlier).unwrap();
            let store = Store::open(file.clone(), LOCAL_KEYS, None);
            assert_eq!(
                seen(&store),
                serde_json::json!({"appSettings": {"fontSize": 1}})
            );
            assert!(
                !store.script().contains("developer.layout"),
                "the page is never given the retired key"
            );
            let written: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
            assert_eq!(
                written,
                serde_json::json!({"version": 1, "values": {"appSettings": {"fontSize": 1}}})
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
            // A file without the key is left as it is: no write on load.
            let stamp = std::fs::metadata(&file).unwrap().modified().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(20));
            let _ = Store::open(file.clone(), LOCAL_KEYS, None);
            assert_eq!(std::fs::metadata(&file).unwrap().modified().unwrap(), stamp);
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn the_script_carries_this_launch_and_only_checked_values() {
        let mut store = Store::memory(LOCAL_KEYS);
        store.write(APP_SETTINGS, r#"{"fontSize":2}"#).unwrap();
        let script = store.script();
        assert!(!script.contains("__PROTOCOLIS_PREFERENCES__"));
        assert!(script.contains(r#""keys":["appSettings"]"#));
        assert!(script.contains(r#""values":{"appSettings":"{\"fontSize\":2}"}"#));
        assert!(script.contains(&format!("\"launch\":\"{}-", std::process::id())));
        assert_ne!(Store::memory(LOCAL_KEYS).launch, "");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_newest_earlier_viewer_store_with_preferences_is_taken_once() {
        use std::time::{Duration, SystemTime};
        let utf16 = |text: &str| {
            text.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<u8>>()
        };
        let root = root("earlier");
        let stores = root.join("data").join("localstorage");
        std::fs::create_dir_all(&stores).unwrap();
        let at =
            |seconds: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000 + seconds);
        // Two earlier launches of this edition; the later one holds the person's current choices.
        earlier::fixture(
            &stores.join("http_127.0.0.1_40001.localstorage"),
            &[
                (APP_SETTINGS, &utf16(r#"{"fontSize":1}"#)),
                (RETIRED_LAYOUT, &utf16("classic")),
            ],
            at(10),
        );
        earlier::fixture(
            &stores.join("http_127.0.0.1_40002.localstorage"),
            &[
                (
                    APP_SETTINGS,
                    &utf16(r#"{"fontSize":2,"expandGroups":false,"viewerToken":"SENTINEL-FIELD"}"#),
                ),
                (RETIRED_LAYOUT, &utf16("classic")), // the retired layout choice of an earlier launch: not taken
                ("protocolis.viewer.token", &utf16("SENTINEL-TOKEN")),
                ("fileInfo", &utf16(r#"[{"name":"SENTINEL-VAULT"}]"#)),
            ],
            at(20),
        );
        // Newer, but not a viewer page of this app, or holding no preference: never the source.
        earlier::fixture(
            &stores.join("https_example.com_0.localstorage"),
            &[(APP_SETTINGS, &utf16(r#"{"fontSize":4}"#))],
            at(40),
        );
        earlier::fixture(
            &stores.join("tauri_localhost_0.localstorage"),
            &[(RETIRED_LAYOUT, &utf16("classic"))],
            at(41),
        );
        earlier::fixture(
            &stores.join("http_127.0.0.1_40003.localstorage"),
            &[("sentinelToken", &utf16("SENTINEL-OTHER"))],
            at(30),
        );
        earlier::fixture(
            &stores.join("http_127.0.0.1_40004.localstorage"),
            &[(APP_SETTINGS, &[0x7b, 0x00, 0x22])],
            at(31),
        ); // odd length: not text
        std::fs::write(
            stores.join("http_127.0.0.1_40005.localstorage"),
            b"not a database",
        )
        .unwrap();
        let before: Vec<(std::ffi::OsString, Vec<u8>)> = {
            let mut files: Vec<_> = std::fs::read_dir(&stores)
                .unwrap()
                .flatten()
                .map(|entry| (entry.file_name(), std::fs::read(entry.path()).unwrap()))
                .collect();
            files.sort();
            files
        };

        let file = root.join("config").join(FILE_NAME);
        let mut store = Store::open(file.clone(), LOCAL_KEYS, Some(&stores));
        assert_eq!(
            seen(&store),
            serde_json::json!({"appSettings": {"expandGroups": false, "fontSize": 2}})
        );
        let written = std::fs::read_to_string(&file).unwrap();
        assert!(!written.contains("SENTINEL"), "{written}");
        assert!(!written.contains("developer.layout"), "{written}");
        let mut after: Vec<_> = std::fs::read_dir(&stores)
            .unwrap()
            .flatten()
            .map(|entry| (entry.file_name(), std::fs::read(entry.path()).unwrap()))
            .collect();
        after.sort();
        assert_eq!(after, before, "the earlier stores are read, never changed");
        assert_eq!(
            std::fs::read_dir(file.parent().unwrap()).unwrap().count(),
            1,
            "the private copy is removed"
        );

        // A later change made in the app is kept, even when a still newer earlier store appears.
        store.write(APP_SETTINGS, r#"{"fontSize":3}"#).unwrap();
        earlier::fixture(
            &stores.join("http_127.0.0.1_40006.localstorage"),
            &[(APP_SETTINGS, &utf16(r#"{"fontSize":0}"#))],
            at(50),
        );
        assert_eq!(
            seen(&Store::open(file.clone(), LOCAL_KEYS, Some(&stores))),
            serde_json::json!({"appSettings": {"fontSize": 3}})
        );

        // With nothing to take, the file is still written: the look happens once.
        let empty = root.join("config-2").join(FILE_NAME);
        assert_eq!(
            Store::open(
                empty.clone(),
                LOCAL_KEYS,
                Some(&root.join("no-such-folder"))
            )
            .read(),
            serde_json::json!({})
        );
        assert!(empty.is_file());
        std::fs::remove_dir_all(root).unwrap();
    }
}
