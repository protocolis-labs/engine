//! Small native mirror of the appearance preference, independent of vault data.
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::Read,
    path::{Path, PathBuf},
    sync::LazyLock,
};
use tauri::window::Color;

pub const PAIRS: [[&str; 2]; 6] = [
    ["dark", "light"],
    ["sd", "sl"],
    ["fb", "bl"],
    ["db", "lb"],
    ["te", "lt"],
    ["dc", "hc"],
];

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Appearance {
    pub theme: String,
    pub auto_switch_theme: bool,
}

impl Default for Appearance {
    fn default() -> Self {
        Self {
            theme: "sd".into(),
            auto_switch_theme: false,
        }
    }
}

impl Appearance {
    pub fn checked(theme: String, auto_switch_theme: bool) -> Result<Self, String> {
        if !PAIRS.iter().flatten().any(|id| *id == theme) {
            return Err("Unknown appearance theme.".into());
        }
        Ok(Self {
            theme,
            auto_switch_theme,
        })
    }

    pub fn resolved(&self, system_dark: bool) -> &str {
        if self.auto_switch_theme {
            if let Some(pair) = PAIRS
                .iter()
                .find(|pair| pair.contains(&self.theme.as_str()))
            {
                return pair[usize::from(!system_dark)];
            }
        }
        &self.theme
    }

    pub fn background(&self, system_dark: bool) -> Color {
        CATALOG[self.resolved(system_dark)].color()
    }

    pub fn script(&self) -> String {
        format!(
            "window.__PROTOCOLIS_APPEARANCE={};",
            serde_json::to_string(self).expect("appearance JSON")
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Palette {
    background: String,
    scheme: String,
}

impl Palette {
    fn color(&self) -> Color {
        Color(
            u8::from_str_radix(&self.background[1..3], 16).expect("validated color"),
            u8::from_str_radix(&self.background[3..5], 16).expect("validated color"),
            u8::from_str_radix(&self.background[5..7], 16).expect("validated color"),
            255,
        )
    }
}

fn parse_catalog(text: &str) -> Result<BTreeMap<String, Palette>, String> {
    let catalog: BTreeMap<String, Palette> =
        serde_json::from_str(text).map_err(|e| e.to_string())?;
    if catalog.len() != 12 {
        return Err("Appearance catalog must have twelve themes.".into());
    }
    for pair in PAIRS {
        for (i, id) in pair.into_iter().enumerate() {
            let palette = catalog.get(id).ok_or("Missing appearance theme.")?;
            if palette.scheme != ["dark", "light"][i]
                || palette.background.len() != 7
                || !palette.background.starts_with('#')
                || !palette.background.as_bytes()[1..]
                    .iter()
                    .all(u8::is_ascii_hexdigit)
            {
                return Err("Invalid appearance palette.".into());
            }
        }
    }
    Ok(catalog)
}

static CATALOG: LazyLock<BTreeMap<String, Palette>> = LazyLock::new(|| {
    parse_catalog(include_str!("../../splash/theme-catalog.json"))
        .expect("valid bundled appearance catalog")
});

pub fn load(file: Option<&Path>) -> Appearance {
    let read = || -> Option<Appearance> {
        let mut body = String::new();
        std::fs::File::open(file?)
            .ok()?
            .take(1025)
            .read_to_string(&mut body)
            .ok()?;
        if body.len() > 1024 {
            return None;
        }
        let value: Appearance = serde_json::from_str(&body).ok()?;
        Appearance::checked(value.theme, value.auto_switch_theme).ok()
    };
    read().unwrap_or_default()
}

/// The single instance serializes saves. Write the complete preference before replacement.
pub fn save(file: &Path, appearance: &Appearance) -> Result<(), String> {
    Appearance::checked(appearance.theme.clone(), appearance.auto_switch_theme)?;
    let directory = file.parent().ok_or("No appearance settings folder.")?;
    std::fs::create_dir_all(directory)
        .map_err(|_| "Could not create appearance settings folder.")?;
    let temp = directory.join(format!(".theme.json.{}", std::process::id()));
    let body =
        serde_json::to_vec(appearance).map_err(|_| "Could not encode appearance settings.")?;
    std::fs::write(&temp, body).map_err(|_| "Could not write appearance settings.")?;
    std::fs::rename(&temp, file).map_err(|_| {
        let _ = std::fs::remove_file(&temp);
        "Could not replace appearance settings.".into()
    })
}

/// Tests cannot fall back to the person's real app configuration.
pub fn settings_file(
    smoke: bool,
    test_root: Option<PathBuf>,
    config: Option<PathBuf>,
) -> Option<PathBuf> {
    if smoke {
        test_root.filter(|root| root.is_absolute())
    } else {
        config
    }
    .map(|root| root.join("theme.json"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_preferences_resolve_without_changing_the_chosen_id() {
        for pair in PAIRS {
            for id in pair {
                let chosen = Appearance::checked(id.into(), false).unwrap();
                assert_eq!(chosen.resolved(true), id);
                assert_eq!(chosen.resolved(false), id);
                let automatic = Appearance::checked(id.into(), true).unwrap();
                assert_eq!(automatic.resolved(true), pair[0]);
                assert_eq!(automatic.resolved(false), pair[1]);
                assert_eq!(automatic.theme, id);
            }
        }
        assert!(Appearance::checked("unknown".into(), false).is_err());
    }
    #[test]
    fn generated_catalog_is_complete_and_color_only() {
        let source = include_str!("../../splash/theme-catalog.json");
        assert!(parse_catalog(source).is_ok());
        assert!(parse_catalog(&source.replace("#002b36", "red;display:none")).is_err());
        assert!(parse_catalog(&source.replace("#002b36", "#gggggg")).is_err());
        assert!(parse_catalog(&source.replace("\"sd\"", "\"unknown\"")).is_err());
        assert_eq!(
            Appearance::default().background(false),
            Color(0, 43, 54, 255)
        );
    }
    #[test]
    fn smoke_never_uses_personal_appearance_configuration() {
        let personal = PathBuf::from("/personal/config");
        let fixture = PathBuf::from("/isolated/fixture");
        assert_eq!(settings_file(true, None, Some(personal.clone())), None);
        assert_eq!(
            settings_file(
                true,
                Some(PathBuf::from("relative")),
                Some(personal.clone())
            ),
            None
        );
        assert_eq!(
            settings_file(true, Some(fixture.clone()), Some(personal.clone())),
            Some(fixture.join("theme.json"))
        );
        assert_eq!(
            settings_file(false, Some(fixture), Some(personal.clone())),
            Some(personal.join("theme.json"))
        );
    }
    #[test]
    fn saves_replace_the_complete_preference_and_reload_with_strict_validation() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../evidence")
            .join(format!(
                "appearance-test-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        let file = root.join("theme.json");
        let first = Appearance::checked("lb".into(), true).unwrap();
        save(&file, &first).unwrap();
        assert_eq!(load(Some(&file)), first);
        let second = Appearance::checked("dark".into(), false).unwrap();
        save(&file, &second).unwrap();
        assert_eq!(load(Some(&file)), second);
        let invalid = Appearance {
            theme: "unknown".into(),
            auto_switch_theme: false,
        };
        assert!(save(&file, &invalid).is_err());
        assert_eq!(load(Some(&file)), second);
        for malformed in [
            "not JSON".to_string(),
            " ".repeat(1025),
            r#"{"theme":"unknown","autoSwitchTheme":false}"#.into(),
            r#"{"theme":"sd","autoSwitchTheme":false,"vault":"data"}"#.into(),
        ] {
            std::fs::write(&file, malformed).unwrap();
            assert_eq!(load(Some(&file)), Appearance::default());
        }
        std::fs::remove_file(file).unwrap();
        std::fs::remove_dir(root).unwrap();
    }

    #[test]
    fn missing_settings_use_the_product_default() {
        assert_eq!(load(None), Appearance::default());
    }
    #[test]
    fn preference_json_is_tiny_strict_and_preserves_auto_choice() {
        let value = Appearance::checked("lb".into(), true).unwrap();
        assert_eq!(
            value.script(),
            "window.__PROTOCOLIS_APPEARANCE={\"theme\":\"lb\",\"autoSwitchTheme\":true};"
        );
        for invalid in [
            r#"{"theme":"sd"}"#,
            r#"{"theme":"sd","autoSwitchTheme":"true"}"#,
            r#"{"theme":"sd","autoSwitchTheme":false,"vault":"data"}"#,
        ] {
            assert!(serde_json::from_str::<Appearance>(invalid).is_err());
        }
    }
}
