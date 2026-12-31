//! What the default pages of the crate share (internal): the HTML around
//! their content, the brand, the colours and the common stylesheet.
//!
//! The pages work under `SecurityHeaders::strict()`: no script, no inline
//! style, and every URL is a path of the application.

use std::fmt::Write;

/// Rules for the layout, the brand and the messages. A page adds its own
/// after them.
macro_rules! common_css {
    () => {
        include_str!("page.css")
    };
}
pub(super) use common_css;

/// Direction of the text of a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TextDirection {
    /// `dir="ltr"`, which is also the default of a page
    #[default]
    LeftToRight,
    /// `dir="rtl"`, for Arabic or Hebrew for instance
    RightToLeft,
}

/// The accent, the accent under the pointer and the text on them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Colors {
    accent: String,
    hover: String,
    on_accent: String,
}

impl Colors {
    /// Gives back the first colour that is not written `#rrggbb`: the values
    /// go into the stylesheet as they are.
    pub(super) fn new(accent: &str, hover: &str, on_accent: &str) -> Result<Self, String> {
        Ok(Self {
            accent: checked_color(accent)?,
            hover: checked_color(hover)?,
            on_accent: checked_color(on_accent)?,
        })
    }

    // The defaults repeat those of page.css; a test compares them.
    pub(super) fn default_light() -> Self {
        Self {
            accent: "#1f5a94".to_string(),
            hover: "#174672".to_string(),
            on_accent: "#ffffff".to_string(),
        }
    }

    pub(super) fn default_dark() -> Self {
        Self {
            accent: "#8ab8e6".to_string(),
            hover: "#a8cbee".to_string(),
            on_accent: "#10202f".to_string(),
        }
    }

    pub(super) fn declarations(&self) -> String {
        format!(
            "--accent: {}; --accent-hover: {}; --on-accent: {};",
            self.accent, self.hover, self.on_accent
        )
    }
}

fn checked_color(color: &str) -> Result<String, String> {
    match color.strip_prefix('#') {
        Some(digits) if digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_hexdigit()) => {
            Ok(color.to_string())
        }
        _ => Err(color.to_string()),
    }
}

/// Whether `url` is a path of this origin, such as `/logo.svg`. Browsers
/// read `\` as `/`, so `/\host` is another origin like `//host`.
pub(super) fn is_local_path(url: &str) -> bool {
    let mut chars = url.chars();
    if chars.next() != Some('/') {
        return false;
    }
    if matches!(chars.next(), Some('/') | Some('\\')) {
        return false;
    }
    !url.chars()
        .any(|c| c == '\\' || c.is_control() || c.is_whitespace())
}

#[derive(Debug, Clone)]
struct Logo {
    url: String,
    name: String,
}

/// The settings of a page that do not depend on its content.
///
/// URLs are checked by the caller, with [`is_local_path`].
#[derive(Debug, Clone)]
pub(super) struct Layout {
    pub(super) application_name: Option<String>,
    logo: Option<Logo>,
    pub(super) lang: String,
    pub(super) direction: TextDirection,
    pub(super) light: Option<Colors>,
    pub(super) dark: Option<Colors>,
    pub(super) stylesheet_url: String,
}

impl Layout {
    pub(super) fn new(stylesheet_url: &str) -> Self {
        Self {
            application_name: None,
            logo: None,
            lang: "en".to_string(),
            direction: TextDirection::default(),
            light: None,
            dark: None,
            stylesheet_url: stylesheet_url.to_string(),
        }
    }

    pub(super) fn set_logo(&mut self, url: String, name: &str) {
        self.logo = Some(Logo {
            url,
            name: name.to_string(),
        });
    }

    /// `stylesheet`, then the colours of the application.
    pub(super) fn css(&self, stylesheet: &str) -> String {
        let mut css = stylesheet.to_string();
        if self.light.is_some() || self.dark.is_some() {
            // Both schemes are written even if one is set: a later `:root`
            // for light would also replace the dark colours above it.
            let light = self.light.clone().unwrap_or_else(Colors::default_light);
            let dark = self.dark.clone().unwrap_or_else(Colors::default_dark);
            css.push_str(&format!(
                "\n:root {{ {} }}\n@media (prefers-color-scheme: dark) {{\n  :root {{ {} }}\n}}\n",
                light.declarations(),
                dark.declarations()
            ));
        }
        css
    }

    /// The whole page. `title` and `heading` are plain text; `content` is
    /// HTML, written as it is after the heading.
    pub(super) fn html(&self, title: &str, heading: &str, content: &str) -> String {
        let direction = match self.direction {
            TextDirection::LeftToRight => "",
            TextDirection::RightToLeft => r#" dir="rtl""#,
        };
        let title = match &self.application_name {
            Some(name) => format!("{title} - {name}"),
            None => title.to_string(),
        };

        format!(
            r#"<!DOCTYPE html>
<html lang="{lang}"{direction}>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>{title}</title>
  <link rel="stylesheet" href="{stylesheet_url}">
</head>
<body>
<main>{brand}
  <h1>{heading}</h1>{content}
</main>
</body>
</html>
"#,
            lang = escape_html(&self.lang),
            title = escape_html(&title),
            stylesheet_url = escape_html(&self.stylesheet_url),
            brand = self.brand(),
            heading = escape_html(heading),
        )
    }

    fn brand(&self) -> String {
        let mut brand = String::new();
        if let Some(logo) = &self.logo {
            let alt = match self.application_name {
                Some(_) => "",
                None => logo.name.as_str(),
            };
            let _ = write!(
                brand,
                "\n  <img class=\"logo\" src=\"{}\" alt=\"{}\">",
                escape_html(&logo.url),
                escape_html(alt)
            );
        }
        if let Some(name) = &self.application_name {
            let _ = write!(brand, "\n  <p class=\"app\">{}</p>", escape_html(name));
        }
        brand
    }
}

/// For element content and quoted attribute values.
pub(super) fn escape_html(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(c),
        }
    }
    escaped
}
