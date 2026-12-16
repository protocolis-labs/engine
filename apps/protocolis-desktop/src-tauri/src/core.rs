use std::{
    ffi::{OsStr, OsString},
    path::{Path, PathBuf},
};
use url::Url;

pub const BRIDGE_READY: &str = "protocolis-desktop-bridge 1";

/// The viewer's fixed loopback port. One address across launches keeps the interface's
/// settings (theme, column widths), which the webview stores per origin. Unassigned by IANA
/// and below every OS's ephemeral range (macOS/Windows 49152+, Linux 32768+).
pub const VIEWER_PORT: u16 = 28417;

/// PROTOCOLIS_PORT overrides the port (0 = any free port). Smoke runs always take any free
/// port: they run beside a person's open window.
pub fn viewer_port(setting: Option<&str>, smoke: bool) -> u16 {
    if smoke {
        return 0;
    }
    setting
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .and_then(|value| value.parse().ok())
        .unwrap_or(VIEWER_PORT)
}

#[derive(Default)]
pub struct StartupParser {
    origin: Option<Url>,
    token: Option<String>,
    open: Option<Url>,
    bridge: bool,
}

pub struct ViewerAddress {
    pub origin: Url,
    pub open: Url,
}

pub(crate) fn valid_token(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub fn viewer_origin(url: &Url) -> bool {
    url.scheme() == "http"
        && url.host_str() == Some("127.0.0.1")
        && url.port().is_some_and(|p| p > 0)
        && url.username().is_empty()
        && url.password().is_none()
}

impl StartupParser {
    pub fn line(&mut self, line: &str) -> Result<Option<ViewerAddress>, String> {
        let line = line.trim();
        if line == BRIDGE_READY {
            self.bridge = true;
        } else if let Some(value) = line.strip_prefix("open ") {
            let url = Url::parse(value).map_err(|_| "Viewer printed an invalid open URL.")?;
            if !viewer_origin(&url) || url.path() != "/" || url.query().is_some() {
                return Err("Viewer open URL is not an IPv4 loopback viewer.".into());
            }
            self.open = Some(url);
        } else if line.starts_with("http:") || line.starts_with("https:") {
            let url = Url::parse(line).map_err(|_| "Viewer printed an invalid origin.")?;
            if !viewer_origin(&url)
                || url.path() != "/"
                || url.query().is_some()
                || url.fragment().is_some()
            {
                return Err("Viewer origin is not an IPv4 loopback viewer.".into());
            }
            self.origin = Some(url);
        } else if valid_token(line) {
            self.token = Some(line.to_string());
        }
        if let (Some(origin), Some(token), Some(open)) = (&self.origin, &self.token, &self.open) {
            if open.origin() != origin.origin()
                || open.fragment() != Some(format!("token={token}").as_str())
            {
                return Err("Viewer URL and token lines do not agree.".into());
            }
            if self.bridge {
                return Ok(Some(ViewerAddress {
                    origin: origin.clone(),
                    open: open.clone(),
                }));
            }
        }
        Ok(None)
    }
}

pub fn same_viewer(url: &Url, origin: Option<&Url>) -> bool {
    origin.is_some_and(|origin| viewer_origin(url) && url.origin() == origin.origin())
}

pub fn splash_url(url: &Url) -> bool {
    ((url.scheme() == "tauri" && url.host_str() == Some("localhost"))
        || (matches!(url.scheme(), "http" | "https") && url.host_str() == Some("tauri.localhost")))
        && matches!(url.path(), "/" | "/index.html")
        && url.query().is_none()
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
}

pub fn external_link(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https" | "mailto")
        && url.username().is_empty()
        && url.password().is_none()
}

#[derive(Clone, Copy)]
pub enum Platform {
    Unix,
    Windows,
}

/// The engine command found for this launch. Only an explicit PROTOCOLIS_APC choice is
/// remembered for later launches (a Dock or Finder launch carries no environment).
pub struct Apc {
    pub path: PathBuf,
    pub chosen: bool,
}

pub const APC_NOT_FOUND: &str = "APC was not found. Protocolis looked in PATH, your login shell's PATH and the usual install folders. Install APC, or open Protocolis once with PROTOCOLIS_APC set to the apc command (it is remembered), then Retry.";

/// Order: PROTOCOLIS_APC, then the command remembered from an earlier PROTOCOLIS_APC launch,
/// then each PATH in `paths` in turn. `paths` is lazy, so the login shell is only asked when
/// this process's own PATH has no apc.
pub fn find_apc(
    override_path: Option<&OsStr>,
    remembered: Option<&Path>,
    paths: impl IntoIterator<Item = OsString>,
    platform: Platform,
    executable: impl Fn(&Path) -> bool,
) -> Result<Apc, String> {
    let in_path = |path: &OsStr, name: &OsStr| -> Option<PathBuf> {
        std::env::split_paths(path)
            .filter(|dir| !dir.as_os_str().is_empty())
            .map(|dir| dir.join(name))
            .find(|p| executable(p))
    };
    if let Some(value) = override_path {
        if value.is_empty() {
            return Err("PROTOCOLIS_APC is empty. Set it to the apc executable.".into());
        }
        let candidate = Path::new(value);
        let found = if candidate.is_absolute() || candidate.components().count() > 1 {
            executable(candidate).then(|| candidate.to_path_buf())
        } else {
            paths.into_iter().find_map(|path| in_path(&path, value))
        };
        return found.map(|path| Apc { path, chosen: true }).ok_or_else(|| {
            "PROTOCOLIS_APC does not name an executable. Set it to the installed apc command."
                .into()
        });
    }
    if let Some(path) = remembered.filter(|p| p.is_absolute() && executable(p)) {
        return Ok(Apc {
            path: path.to_path_buf(),
            chosen: false,
        });
    }
    let names: &[&str] = match platform {
        Platform::Unix => &["apc"],
        Platform::Windows => &["apc.exe", "apc.cmd", "apc.bat", "apc"],
    };
    for path in paths {
        for name in names {
            if let Some(found) = in_path(&path, OsStr::new(name)) {
                return Ok(Apc {
                    path: found,
                    chosen: false,
                });
            }
        }
    }
    Err(APC_NOT_FOUND.into())
}

/// The desktop shows only a vault file in the file manager: an absolute path to an existing
/// regular `.kdbx` file. Absolute paths never read as a command-line option.
pub fn revealable_vault(path: &Path, is_file: impl Fn(&Path) -> bool) -> Result<(), String> {
    if !path.is_absolute() {
        return Err("Only an absolute vault path can be shown.".into());
    }
    let kdbx = path
        .extension()
        .and_then(OsStr::to_str)
        .is_some_and(|ext| ext.eq_ignore_ascii_case("kdbx"));
    if !kdbx {
        return Err("Only a .kdbx vault can be shown.".into());
    }
    if !is_file(path) {
        return Err("The vault file is missing.".into());
    }
    Ok(())
}

/// Where installers put apc when a GUI launch's PATH does not reach it. `base` is the home
/// folder on Unix and %APPDATA% on Windows.
pub fn usual_folders(base: Option<&Path>, platform: Platform) -> Vec<PathBuf> {
    match platform {
        Platform::Unix => {
            let mut dirs: Vec<PathBuf> = base
                .map(|home| {
                    [
                        ".local/bin",
                        ".npm-global/bin",
                        ".bun/bin",
                        ".volta/bin",
                        "bin",
                    ]
                    .iter()
                    .map(|dir| home.join(dir))
                    .collect()
                })
                .unwrap_or_default();
            dirs.extend(["/opt/homebrew/bin", "/usr/local/bin"].map(PathBuf::from));
            dirs
        }
        // npm's default global prefix; the user's PATH (from the registry) covers the rest.
        Platform::Windows => base
            .map(|app_data| vec![app_data.join("npm")])
            .unwrap_or_default(),
    }
}

/// The login shell prints its environment between two marker lines; take PATH from it.
pub fn path_from_env_dump(output: &str, marker: &str) -> Option<OsString> {
    let mut parts = output.split(marker);
    parts.next()?;
    let block = parts.next()?;
    block
        .lines()
        .find_map(|line| line.strip_prefix("PATH="))
        .filter(|value| !value.is_empty())
        .map(OsString::from)
}

/// The child's PATH: apc's own folder first (npm and Homebrew put node beside it), then the
/// login shell's PATH, this process's PATH and the usual folders, without repeats.
pub fn child_path(
    apc: &Path,
    shell: Option<&OsStr>,
    current: Option<&OsStr>,
    usual: &[PathBuf],
) -> Option<OsString> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut add = |dir: PathBuf| {
        if !dir.as_os_str().is_empty() && !dirs.contains(&dir) {
            dirs.push(dir);
        }
    };
    if let Some(parent) = apc.parent() {
        add(parent.to_path_buf());
    }
    for path in [shell, current].into_iter().flatten() {
        std::env::split_paths(path).for_each(&mut add);
    }
    usual.iter().cloned().for_each(add);
    std::env::join_paths(dirs).ok()
}

pub fn is_executable(path: &Path) -> bool {
    let Ok(metadata) = path.metadata() else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }
    #[cfg(windows)]
    {
        true
    }
}

// Diagnostics may contain startup lines. Never display or log token-shaped words.
pub fn redact(text: &str) -> String {
    let mut output = String::new();
    let mut word = String::new();
    let flush = |word: &mut String, output: &mut String| {
        if word.len() >= 32 {
            output.push_str("[redacted]");
        } else {
            output.push_str(word);
        }
        word.clear();
    };
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
            word.push(c);
        } else {
            flush(&mut word, &mut output);
            output.push(c);
        }
    }
    flush(&mut word, &mut output);
    output.chars().take(4000).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    const TOKEN: &str = "abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
    fn parser() -> StartupParser {
        let mut p = StartupParser::default();
        assert!(p.line(BRIDGE_READY).unwrap().is_none());
        p
    }
    #[test]
    fn complete_startup() {
        let mut p = parser();
        assert!(p.line("http://127.0.0.1:12345\r\n").unwrap().is_none());
        assert!(p.line(TOKEN).unwrap().is_none());
        let result = p
            .line(&format!("open http://127.0.0.1:12345/#token={TOKEN}"))
            .unwrap()
            .unwrap();
        assert_eq!(result.origin.as_str(), "http://127.0.0.1:12345/");
    }
    #[test]
    fn partial_output_never_ready() {
        let mut p = parser();
        for line in ["", "warning: starting", "http://127.0.0.1:12345", TOKEN] {
            assert!(p.line(line).unwrap().is_none());
        }
    }
    #[test]
    fn requires_security_bridge() {
        let mut p = StartupParser::default();
        for line in [
            "http://127.0.0.1:12345".into(),
            TOKEN.into(),
            format!("open http://127.0.0.1:12345/#token={TOKEN}"),
        ] {
            assert!(p.line(&line).unwrap().is_none());
        }
        assert!(p.line(BRIDGE_READY).unwrap().is_some());
    }
    #[test]
    fn refuses_remote_or_malformed_origins() {
        for url in [
            "https://127.0.0.1:12345",
            "http://localhost:12345",
            "http://127.0.0.1:0",
            "http://127.0.0.1",
            "http://evil.test:12345",
            "http://127.0.0.1:12345/other",
            "http://u:p@127.0.0.1:12345",
            "open not-a-url",
        ] {
            assert!(parser().line(url).is_err(), "{url}");
        }
    }
    #[test]
    fn refuses_mismatched_open_origin_and_token() {
        for line in [
            format!("open http://127.0.0.1:23456/#token={TOKEN}"),
            "open http://127.0.0.1:12345/#token=wrong".into(),
        ] {
            let mut p = parser();
            p.line("http://127.0.0.1:12345").unwrap();
            p.line(TOKEN).unwrap();
            assert!(p.line(&line).is_err());
        }
    }
    #[test]
    fn short_token_is_incomplete() {
        let mut p = parser();
        p.line("http://127.0.0.1:12345").unwrap();
        p.line("short").unwrap();
        assert!(p
            .line("open http://127.0.0.1:12345/#token=short")
            .unwrap()
            .is_none());
    }
    #[test]
    fn navigation_is_exact_origin() {
        let origin = Url::parse("http://127.0.0.1:12345").unwrap();
        for path in ["/", "/index.html", "/#sessions", "/v1/health"] {
            assert!(same_viewer(&origin.join(path).unwrap(), Some(&origin)));
        }
        for value in [
            "http://127.0.0.1:12346",
            "http://localhost:12345",
            "https://127.0.0.1:12345",
            "http://127.0.0.1.evil.test:12345",
            "http://user@127.0.0.1:12345",
            "file:///etc/passwd",
            "javascript:alert(1)",
        ] {
            assert!(
                !same_viewer(&Url::parse(value).unwrap(), Some(&origin)),
                "{value}"
            );
        }
        assert!(!same_viewer(&origin, None));
    }
    #[test]
    fn splash_has_no_other_local_files() {
        for value in [
            "tauri://localhost/index.html",
            "http://tauri.localhost/index.html#error=test",
        ] {
            assert!(splash_url(&Url::parse(value).unwrap()));
        }
        for value in [
            "tauri://localhost/secret",
            "http://tauri.localhost.evil/index.html",
            "http://tauri.localhost:123/index.html",
        ] {
            assert!(!splash_url(&Url::parse(value).unwrap()));
        }
    }
    #[test]
    fn splash_uses_only_the_exact_app_origin_and_path() {
        for value in [
            "tauri://localhost/index.html",
            "http://tauri.localhost/index.html",
            "https://tauri.localhost/index.html#connection",
        ] {
            assert!(splash_url(&Url::parse(value).unwrap()), "{value}");
        }
        for value in [
            "https://example.com/index.html",
            "http://127.0.0.1/index.html",
            "tauri://localhost/index.html/other",
            "tauri://localhost/index.html?server=x",
            "tauri://localhost:123/index.html",
            "tauri://user@localhost/index.html",
            "tauri://localhost/assets/app.js",
            "http://tauri.localhost.evil/index.html",
        ] {
            assert!(!splash_url(&Url::parse(value).unwrap()), "{value}");
        }
    }
    #[test]
    fn external_handoff_refuses_executable_schemes() {
        for value in ["https://protocolis.co/help", "mailto:help@example.test"] {
            assert!(external_link(&Url::parse(value).unwrap()));
        }
        for value in [
            "file:///app",
            "javascript:alert(1)",
            "data:text/html,test",
            "https://user:secret@example.test",
        ] {
            assert!(!external_link(&Url::parse(value).unwrap()));
        }
    }
    fn paths(values: &[&str]) -> Vec<OsString> {
        values.iter().map(OsString::from).collect()
    }
    #[test]
    fn lookup_override_has_precedence() {
        let result = find_apc(
            Some(OsStr::new("/chosen/apc")),
            Some(Path::new("/remembered/apc")),
            paths(&["/bin"]),
            Platform::Unix,
            |p| {
                p == Path::new("/chosen/apc")
                    || p == Path::new("/remembered/apc")
                    || p == Path::new("/bin/apc")
            },
        )
        .unwrap();
        assert_eq!(result.path, Path::new("/chosen/apc"));
        assert!(result.chosen);
    }
    #[test]
    fn lookup_invalid_override_does_not_fall_back() {
        assert!(find_apc(
            Some(OsStr::new("/bad/apc")),
            Some(Path::new("/remembered/apc")),
            paths(&["/bin"]),
            Platform::Unix,
            |p| p == Path::new("/bin/apc") || p == Path::new("/remembered/apc")
        )
        .is_err());
        assert!(find_apc(
            Some(OsStr::new("")),
            None,
            paths(&[]),
            Platform::Unix,
            |_| true
        )
        .is_err());
    }
    #[test]
    fn lookup_bare_override_searches_path_and_is_remembered() {
        let result = find_apc(
            Some(OsStr::new("apc-preview")),
            None,
            paths(&["/tools"]),
            Platform::Unix,
            |p| p == Path::new("/tools/apc-preview"),
        )
        .unwrap();
        assert_eq!(result.path, Path::new("/tools/apc-preview"));
        assert!(result.chosen);
    }
    #[test]
    fn lookup_remembered_before_path_but_only_when_usable() {
        let found = find_apc(
            None,
            Some(Path::new("/remembered/apc")),
            paths(&["/bin"]),
            Platform::Unix,
            |p| p == Path::new("/remembered/apc") || p == Path::new("/bin/apc"),
        )
        .unwrap();
        assert_eq!(found.path, Path::new("/remembered/apc"));
        assert!(!found.chosen);
        for remembered in ["/gone/apc", "relative/apc"] {
            let found = find_apc(
                None,
                Some(Path::new(remembered)),
                paths(&["/bin"]),
                Platform::Unix,
                |p| p == Path::new("/bin/apc") || p == Path::new("relative/apc"),
            )
            .unwrap();
            assert_eq!(found.path, Path::new("/bin/apc"), "{remembered}");
        }
    }
    #[test]
    fn lookup_path_order_and_spaces() {
        let path = std::env::join_paths(["/first", "/second path"]).unwrap();
        let result = find_apc(None, None, vec![path], Platform::Unix, |p| {
            p == Path::new("/second path/apc")
        })
        .unwrap();
        assert_eq!(result.path, Path::new("/second path/apc"));
        assert!(!result.chosen);
    }
    #[test]
    fn lookup_asks_the_login_shell_only_when_path_has_no_apc() {
        let lazy = std::iter::once(OsString::from("/bin")).chain(std::iter::once_with(|| {
            panic!("login shell asked needlessly")
        }));
        let found = find_apc(None, None, lazy, Platform::Unix, |p| {
            p == Path::new("/bin/apc")
        });
        assert_eq!(found.unwrap().path, Path::new("/bin/apc"));
        let later = std::iter::once(OsString::from("/usr/bin")).chain(std::iter::once_with(|| {
            OsString::from("/Users/me/.local/bin")
        }));
        let found = find_apc(None, None, later, Platform::Unix, |p| {
            p == Path::new("/Users/me/.local/bin/apc")
        });
        assert_eq!(found.unwrap().path, Path::new("/Users/me/.local/bin/apc"));
    }
    #[test]
    fn lookup_windows_exe_and_cmd() {
        for name in ["apc.exe", "apc.cmd"] {
            let expected = Path::new("/tools").join(name);
            assert_eq!(
                find_apc(None, None, paths(&["/tools"]), Platform::Windows, |p| p
                    == expected)
                .unwrap()
                .path,
                expected
            );
        }
    }
    #[test]
    fn lookup_missing_and_empty_path() {
        let missing = find_apc(None, None, paths(&[]), Platform::Unix, |_| true);
        assert_eq!(missing.err().as_deref(), Some(APC_NOT_FOUND));
        assert!(find_apc(None, None, paths(&[""]), Platform::Unix, |_| true).is_err());
    }
    #[test]
    fn usual_folders_cover_npm_homebrew_and_local_bin() {
        let unix = usual_folders(Some(Path::new("/Users/me")), Platform::Unix);
        for dir in [
            "/Users/me/.local/bin",
            "/Users/me/.npm-global/bin",
            "/opt/homebrew/bin",
            "/usr/local/bin",
        ] {
            assert!(unix.contains(&PathBuf::from(dir)), "{dir}");
        }
        assert_eq!(
            usual_folders(
                Some(Path::new("C:/Users/me/AppData/Roaming")),
                Platform::Windows
            ),
            vec![PathBuf::from("C:/Users/me/AppData/Roaming/npm")]
        );
        assert_eq!(usual_folders(None, Platform::Unix).len(), 2);
    }
    #[test]
    fn login_shell_path_is_read_between_markers_only() {
        let marker = "__PROTOCOLIS_ENV__";
        let output = format!(
            "motd PATH=/noise\n{marker}\nHOME=/Users/me\nPATH=/a:/b c\n{marker}\nPATH=/late\n"
        );
        assert_eq!(
            path_from_env_dump(&output, marker),
            Some(OsString::from("/a:/b c"))
        );
        assert_eq!(path_from_env_dump("PATH=/x\n", marker), None);
        assert_eq!(
            path_from_env_dump(&format!("{marker}\nPATH=\n{marker}\n"), marker),
            None
        );
    }
    #[test]
    fn child_path_puts_apc_folder_first_without_repeats() {
        let joined = child_path(
            Path::new("/opt/homebrew/bin/apc"),
            Some(OsStr::new("/Users/me/.nvm/bin:/opt/homebrew/bin")),
            Some(OsStr::new("/usr/bin:/bin")),
            &[PathBuf::from("/usr/local/bin"), PathBuf::from("/usr/bin")],
        )
        .unwrap();
        let dirs: Vec<PathBuf> = std::env::split_paths(&joined).collect();
        assert_eq!(
            dirs,
            [
                "/opt/homebrew/bin",
                "/Users/me/.nvm/bin",
                "/usr/bin",
                "/bin",
                "/usr/local/bin"
            ]
            .map(PathBuf::from)
        );
    }
    #[test]
    fn reveal_accepts_only_an_existing_absolute_kdbx() {
        let exists = |p: &Path| {
            p == Path::new("/Users/me/vaults/Passwords.kdbx")
                || p == Path::new("/Users/me/vaults/Upper.KDBX")
        };
        assert!(revealable_vault(Path::new("/Users/me/vaults/Passwords.kdbx"), exists).is_ok());
        assert!(revealable_vault(Path::new("/Users/me/vaults/Upper.KDBX"), exists).is_ok());
        for (path, message) in [
            ("-vault/Passwords.kdbx", "absolute"),
            ("vaults/Passwords.kdbx", "absolute"),
            ("/Users/me/.ssh/id_ed25519", ".kdbx"),
            ("/Users/me/vaults", ".kdbx"),
            ("/Users/me/vaults/Gone.kdbx", "missing"),
        ] {
            let error = revealable_vault(Path::new(path), exists).unwrap_err();
            assert!(error.contains(message), "{path}: {error}");
        }
    }
    #[test]
    fn port_is_fixed_unless_overridden_and_smoke_takes_any() {
        assert_eq!(viewer_port(None, false), VIEWER_PORT);
        assert_eq!(viewer_port(Some(" "), false), VIEWER_PORT);
        assert_eq!(viewer_port(Some("not-a-port"), false), VIEWER_PORT);
        assert_eq!(viewer_port(Some("31000"), false), 31000);
        assert_eq!(viewer_port(Some("0"), false), 0);
        assert_eq!(viewer_port(None, true), 0);
        assert_eq!(viewer_port(Some("31000"), true), 0);
    }
    #[test]
    fn redaction_retains_error_not_token() {
        let message = redact(&format!(
            "Cannot load UI; open http://127.0.0.1:12345/#token={TOKEN}\n{TOKEN}"
        ));
        assert!(message.contains("Cannot load UI"));
        assert!(!message.contains(TOKEN));
    }
}
