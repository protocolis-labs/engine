//! The desktop's own colours for the "System" theme. On Linux they are the named colours GTK apps get from the desktop
//! (its GTK theme and the person's gtk.css). Elsewhere, and where the colours can't be read well, there are none and
//! the page uses Protocolis's dark or light theme.
use serde::Serialize;
use tauri::window::Color;

pub type Rgb = [u8; 3];

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Look {
    dark: bool,
    background: String,
    sidebar: String,
    text: String,
    accent: String,
    accent_ink: String,
    error: String,
    /// How much of the left column's colour stays. Only a desktop that names `glass_sidebar_color` has glass.
    pub glass: Option<f64>,
}

pub struct Colors {
    pub background: Rgb,
    pub sidebar: Option<Rgb>,
    pub text: Rgb,
    pub accent: Rgb,
    pub accent_ink: Option<Rgb>,
    pub error: Option<Rgb>,
    pub glass: Option<f64>,
}

fn luminance(color: Rgb) -> f64 {
    let part = |value: u8| {
        let value = f64::from(value) / 255.0;
        if value <= 0.03928 { value / 12.92 } else { ((value + 0.055) / 1.055).powf(2.4) }
    };
    0.2126 * part(color[0]) + 0.7152 * part(color[1]) + 0.0722 * part(color[2])
}
fn contrast(a: Rgb, b: Rgb) -> f64 {
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}
fn mix(color: Rgb, into: Rgb, amount: f64) -> Rgb {
    std::array::from_fn(|i| (f64::from(into[i]) + (f64::from(color[i]) - f64::from(into[i])) * amount).round() as u8)
}
/// The colour itself where it can be read on the background, else as much of the text colour as that takes.
fn readable(color: Rgb, colors: &Colors, least: f64) -> Rgb {
    (0..=10)
        .map(|step| mix(colors.text, color, f64::from(step) / 10.0))
        .find(|color| contrast(*color, colors.background) >= least)
        .unwrap_or(colors.text)
}
fn hex(color: Rgb) -> String {
    format!("#{:02x}{:02x}{:02x}", color[0], color[1], color[2])
}

impl Look {
    pub fn from_colors(colors: Colors) -> Option<Self> {
        if contrast(colors.text, colors.background) < 4.5 {
            return None;
        }
        let accent = readable(colors.accent, &colors, 3.0);
        let ink = colors.accent_ink.filter(|ink| contrast(*ink, accent) >= 4.5).unwrap_or_else(|| {
            if contrast([0; 3], accent) > contrast([255; 3], accent) { [0; 3] } else { [255; 3] }
        });
        let sidebar = colors
            .sidebar
            .filter(|sidebar| contrast(colors.text, *sidebar) >= 4.5)
            .unwrap_or_else(|| mix(colors.text, colors.background, 0.05));
        Some(Self {
            dark: luminance(colors.background) < luminance(colors.text),
            background: hex(colors.background),
            sidebar: hex(sidebar),
            text: hex(colors.text),
            accent: hex(accent),
            accent_ink: hex(ink),
            error: hex(readable(colors.error.unwrap_or([224, 27, 36]), &colors, 3.0)),
            glass: colors.glass.filter(|glass| *glass > 0.0 && *glass < 1.0),
        })
    }
    /// What the window paints before and behind the page.
    pub fn color(&self) -> Color {
        if self.glass.is_some() {
            return Color(0, 0, 0, 0);
        }
        let part = |at: usize| u8::from_str_radix(&self.background[at..at + 2], 16).expect("made by hex()");
        Color(part(1), part(3), part(5), 255)
    }
}

pub fn script(look: Option<&Look>) -> String {
    format!("window.__PROTOCOLIS_SYSTEM_LOOK={};", serde_json::to_string(&look).expect("look JSON"))
}

#[cfg(target_os = "linux")]
mod desktop {
    use super::{Colors, Look, Rgb};
    use gtk::{gdk, gio, glib, prelude::*};
    use std::{cell::RefCell, path::PathBuf, rc::Rc, time::Duration};

    fn css() -> PathBuf {
        glib::user_config_dir().join("gtk-3.0/gtk.css")
    }

    /// GTK reads gtk.css once, at the start. Reading it again here is how a change arrives while the window is open.
    pub fn read() -> Option<Look> {
        let context = gtk::Label::new(None).style_context();
        let own = gtk::CssProvider::new();
        if let Ok(text) = std::fs::read_to_string(css()) {
            // Only the colours: one line GTK doesn't know, such as those for newer apps, would discard the whole file.
            let colors: Vec<&str> = text.lines().filter(|line| line.trim_start().starts_with("@define-color")).collect();
            let _ = own.load_from_data(colors.join("\n").as_bytes());
            context.add_provider(&own, gtk::STYLE_PROVIDER_PRIORITY_USER + 1);
        }
        let named = |names: &[&str]| -> Option<gdk::RGBA> { names.iter().find_map(|name| context.lookup_color(name)) };
        let rgb = |color: gdk::RGBA| -> Rgb {
            [color.red(), color.green(), color.blue()].map(|part| (part.clamp(0.0, 1.0) * 255.0).round() as u8)
        };
        Look::from_colors(Colors {
            background: rgb(named(&["window_bg_color", "theme_bg_color"])?),
            sidebar: named(&["sidebar_bg_color"]).map(rgb),
            text: rgb(named(&["window_fg_color", "theme_fg_color"])?),
            accent: rgb(named(&["accent_bg_color", "theme_selected_bg_color"])?),
            accent_ink: named(&["accent_fg_color", "theme_selected_fg_color"]).map(rgb),
            error: named(&["destructive_color", "error_color"]).map(rgb),
            glass: named(&["glass_sidebar_color"]).map(|color| color.alpha()),
        })
    }

    /// Calls back on the main thread, once things have settled, when the desktop changes its colours.
    pub fn watch(changed: impl Fn(Option<Look>) + 'static) {
        let changed = Rc::new(changed);
        let waiting: Rc<RefCell<Option<glib::SourceId>>> = Rc::default();
        let soon = move || {
            if let Some(earlier) = waiting.borrow_mut().take() {
                earlier.remove();
            }
            let (changed, done) = (changed.clone(), waiting.clone());
            *waiting.borrow_mut() = Some(glib::timeout_add_local_once(Duration::from_millis(200), move || {
                done.borrow_mut().take();
                changed(read());
            }));
        };
        if let Some(settings) = gtk::Settings::default() {
            let soon = soon.clone();
            settings.connect_gtk_theme_name_notify(move |_| soon());
        }
        if let Ok(monitor) = gio::File::for_path(css()).monitor_file(gio::FileMonitorFlags::NONE, gio::Cancellable::NONE) {
            monitor.connect_changed(move |_, _, _, _| soon());
            std::mem::forget(monitor); // for as long as the app runs
        }
    }

    /// Without the desktop's settings lists GTK reports a text resolution of -1, and WebKit then scales the page by a
    /// negative number and draws it squashed to nothing. Use the ordinary 96 instead.
    pub fn repair_text_size() {
        if let Some(screen) = gdk::Screen::default() {
            if screen.resolution() <= 0.0 {
                screen.set_resolution(96.0);
            }
        }
    }
}
#[cfg(target_os = "linux")]
pub use desktop::{read, repair_text_size, watch};

#[cfg(not(target_os = "linux"))]
pub fn read() -> Option<Look> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    fn colors() -> Colors {
        Colors {
            background: [0x11, 0x15, 0x0c],
            sidebar: Some([0x19, 0x1d, 0x14]),
            text: [0xe1, 0xde, 0xd5],
            accent: [0xda, 0xc1, 0x87],
            accent_ink: Some([0x10, 0x10, 0x14]),
            error: Some([0xdc, 0x82, 0x70]),
            glass: Some(0.88),
        }
    }
    #[test]
    fn readable_colors_are_passed_on_as_they_are() {
        let look = Look::from_colors(colors()).unwrap();
        assert_eq!(
            script(Some(&look)),
            r##"window.__PROTOCOLIS_SYSTEM_LOOK={"dark":true,"background":"#11150c","sidebar":"#191d14","text":"#e1ded5","accent":"#dac187","accentInk":"#101014","error":"#dc8270","glass":0.88};"##
        );
        assert_eq!(look.color(), Color(0, 0, 0, 0));
        let solid = Look::from_colors(Colors { glass: None, ..colors() }).unwrap();
        assert_eq!(solid.color(), Color(0x11, 0x15, 0x0c, 255));
        assert_eq!(script(None), "window.__PROTOCOLIS_SYSTEM_LOOK=null;");
    }
    #[test]
    fn unreadable_colors_are_mended_or_refused() {
        assert!(Look::from_colors(Colors { text: [0x30, 0x30, 0x30], ..colors() }).is_none());
        // GTK's own dark theme has a blue that is too dark for text.
        let dim = Look::from_colors(Colors { accent: [0x15, 0x30, 0x40], accent_ink: Some([0x20; 3]), ..colors() }).unwrap();
        let rgb = |text: &str| -> Rgb { std::array::from_fn(|i| u8::from_str_radix(&text[1 + 2 * i..3 + 2 * i], 16).unwrap()) };
        assert!(contrast(rgb(&dim.accent), colors().background) >= 3.0);
        assert!(contrast(rgb(&dim.accent_ink), rgb(&dim.accent)) >= 4.5);
        let light = Look::from_colors(Colors { background: [250; 3], text: [20; 3], sidebar: Some([30; 3]), glass: Some(1.0), ..colors() }).unwrap();
        assert!(!light.dark && light.glass.is_none() && contrast(rgb(&light.sidebar), [20; 3]) >= 4.5);
    }
}
