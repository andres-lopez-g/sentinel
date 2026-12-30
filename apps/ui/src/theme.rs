//! Sentinel desktop design tokens: cold slate liquid glass, frosted graphite surfaces
//! and restrained chrome/gunmetal accents.
//!
//! The native console keeps one dark theme: deep slate-blue neutrals (never pure
//! black/white), frosted graphite glass panels drawn by `rune-fx`, cool ice-steel for
//! focus and selection, and desaturated semantic tones that always pair with a written
//! severity/status label rather than colour alone.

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
    pub card: Color,
    pub control: Color,
    pub code_bg: Color,
    pub border: Color,
    pub border_strong: Color,
    pub text: Color,
    pub text_secondary: Color,
    pub text_muted: Color,
    pub accent: Color,
    pub accent_hover: Color,
    pub accent_fg: Color,
    pub accent_soft: Color,
    pub primary: Color,
    pub primary_hover: Color,
    pub primary_press: Color,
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
            bg: oklch(0.145, 0.014, 250.0),
            surface: oklch(0.205, 0.013, 250.0),
            surface_raised: oklch(0.255, 0.014, 250.0),
            field: oklch(0.155, 0.012, 250.0),
            card: oklcha(0.82, 0.018, 250.0, 0.055),
            control: oklcha(0.82, 0.018, 250.0, 0.075),
            code_bg: oklcha(0.075, 0.010, 250.0, 0.62),
            border: oklcha(0.88, 0.015, 245.0, 0.11),
            border_strong: oklcha(0.90, 0.015, 245.0, 0.20),
            text: oklch(0.955, 0.006, 250.0),
            text_secondary: oklch(0.785, 0.012, 250.0),
            text_muted: oklch(0.625, 0.014, 250.0),
            accent: oklch(0.82, 0.045, 240.0),
            accent_hover: oklch(0.88, 0.045, 240.0),
            accent_fg: oklch(0.18, 0.018, 250.0),
            accent_soft: oklcha(0.82, 0.045, 240.0, 0.14),
            primary: oklch(0.305, 0.036, 250.0),
            primary_hover: oklch(0.365, 0.040, 250.0),
            primary_press: oklch(0.265, 0.030, 250.0),
            success: oklch(0.75, 0.085, 155.0),
            success_soft: oklcha(0.75, 0.085, 155.0, 0.15),
            warning: oklch(0.81, 0.095, 82.0),
            warning_soft: oklcha(0.81, 0.095, 82.0, 0.15),
            danger: oklch(0.70, 0.13, 25.0),
            danger_soft: oklcha(0.70, 0.13, 25.0, 0.16),
            info: oklch(0.73, 0.065, 240.0),
            info_soft: oklcha(0.73, 0.065, 240.0, 0.15),
            hover: oklcha(0.90, 0.015, 245.0, 0.055),
            press: oklcha(0.90, 0.015, 245.0, 0.095),
        }
    }

    /// Colour + soft background for a severity/risk or incident status label.
    pub fn severity_colors(&self, value: &str) -> (Color, Color) {
        match value {
            "critical" => (self.danger, self.danger_soft),
            "high" | "open" => (self.warning, self.warning_soft),
            "medium" | "investigating" => (self.info, self.info_soft),
            "resolved" | "low" => (self.success, self.success_soft),
            "closed" => (self.text_secondary, self.raised_soft()),
            _ => (self.text_secondary, self.raised_soft()),
        }
    }

    pub fn raised_soft(&self) -> Color {
        oklcha(0.90, 0.015, 245.0, 0.065)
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
        "precursor" => "Precursor",
        _ => "Evidencia",
    }
}
