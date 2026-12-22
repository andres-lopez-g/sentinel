//! Sentinel desktop design tokens: warm graphite surfaces and one amber signal.
//!
//! The native console keeps the same single dark theme as the embedded
//! explorer: tinted neutrals (never pure black/white), amber reserved for
//! primary actions, focus and selection, and semantic tones that always pair
//! with a written severity/status label rather than colour alone.

use rune::tok::TextStyle;
use rune::{Color, oklch, oklcha};

pub const BODY: TextStyle = TextStyle::new(13.0, 400.0);
pub const SMALL: TextStyle = TextStyle::new(12.0, 400.0);
pub const LABEL: TextStyle = TextStyle::new(11.5, 600.0);
pub const SECTION: TextStyle = TextStyle::new(15.5, 600.0);
pub const TITLE: TextStyle = TextStyle::new(20.0, 650.0);
pub const BRAND: TextStyle = TextStyle::new(15.0, 650.0);
pub const MONO: TextStyle = TextStyle::new(12.0, 400.0).mono();
pub const MONO_SMALL: TextStyle = TextStyle::new(11.0, 400.0).mono();

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub bg: Color,
    pub surface: Color,
    pub surface_raised: Color,
    pub field: Color,
    pub border: Color,
    pub border_strong: Color,
    pub text: Color,
    pub text_secondary: Color,
    pub text_muted: Color,
    pub accent: Color,
    pub accent_hover: Color,
    pub accent_fg: Color,
    pub accent_soft: Color,
    pub success: Color,
    pub success_soft: Color,
    pub warning: Color,
    pub warning_soft: Color,
    pub danger: Color,
    pub danger_soft: Color,
    pub info: Color,
    pub info_soft: Color,
    pub hover: Color,
    pub press: Color,
}

impl Palette {
    pub fn dark() -> Self {
        Self {
            bg: oklch(0.165, 0.006, 68.0),
            surface: oklch(0.205, 0.007, 68.0),
            surface_raised: oklch(0.245, 0.008, 70.0),
            field: oklch(0.145, 0.006, 68.0),
            border: oklcha(0.9, 0.02, 75.0, 0.10),
            border_strong: oklcha(0.9, 0.02, 75.0, 0.18),
            text: oklch(0.945, 0.008, 78.0),
            text_secondary: oklch(0.75, 0.012, 72.0),
            text_muted: oklch(0.58, 0.010, 68.0),
            accent: oklch(0.79, 0.145, 76.0),
            accent_hover: oklch(0.85, 0.14, 78.0),
            accent_fg: oklch(0.19, 0.02, 70.0),
            accent_soft: oklcha(0.79, 0.145, 76.0, 0.16),
            success: oklch(0.74, 0.11, 150.0),
            success_soft: oklcha(0.74, 0.11, 150.0, 0.15),
            warning: oklch(0.82, 0.13, 86.0),
            warning_soft: oklcha(0.82, 0.13, 86.0, 0.16),
            danger: oklch(0.68, 0.18, 25.0),
            danger_soft: oklcha(0.68, 0.18, 25.0, 0.17),
            info: oklch(0.70, 0.09, 235.0),
            info_soft: oklcha(0.70, 0.09, 235.0, 0.15),
            hover: oklcha(0.95, 0.02, 80.0, 0.045),
            press: oklcha(0.95, 0.02, 80.0, 0.08),
        }
    }

    /// Colour + soft background for a severity/risk or incident status label.
    pub fn severity_colors(&self, value: &str) -> (Color, Color) {
        match value {
            "critical" => (self.danger, self.danger_soft),
            "high" | "open" => (self.accent, self.accent_soft),
            "medium" | "investigating" => (self.warning, self.warning_soft),
            "resolved" => (self.success, self.success_soft),
            "closed" => (self.text_secondary, self.raised_soft()),
            "low" => (self.info, self.info_soft),
            _ => (self.text_secondary, self.raised_soft()),
        }
    }

    pub fn raised_soft(&self) -> Color {
        oklcha(0.95, 0.02, 80.0, 0.06)
    }

    pub fn outcome_colors(&self, value: &str) -> (Color, Color) {
        match value {
            "success" => (self.success, self.success_soft),
            "failure" => (self.danger, self.danger_soft),
            _ => (self.text_secondary, self.raised_soft()),
        }
    }
}

pub fn palette() -> Palette {
    Palette::dark()
}

/// Human label for an API status value; the value itself is always shown as text too.
pub fn status_label(value: &str) -> &'static str {
    match value {
        "open" => "Abierto",
        "investigating" => "En investigación",
        "resolved" => "Resuelto",
        "closed" => "Cerrado",
        _ => "Desconocido",
    }
}

pub fn severity_label(value: &str) -> &'static str {
    match value {
        "critical" => "Crítico",
        "high" => "Alto",
        "medium" => "Medio",
        "low" => "Bajo",
        _ => "Desconocido",
    }
}

pub fn outcome_label(value: &str) -> &'static str {
    match value {
        "success" => "Éxito",
        "failure" => "Fallo",
        "unknown" => "Desconocido",
        _ => "Desconocido",
    }
}

pub fn timeline_kind_label(value: &str) -> &'static str {
    match value {
        "created" => "Apertura",
        "status" => "Cambio de estado",
        "note" => "Nota",
        _ => "Evento",
    }
}

pub fn alert_role_label(value: &str) -> &'static str {
    match value {
        "trigger" => "Disparador",
        "failure" => "Fallo previo",
        _ => "Evidencia",
    }
}
