//! Rune view tree for the Sentinel native analyst console.
//!
//! The visual layer is a cold-slate liquid-glass console: an ambient mesh-gradient
//! backdrop, frosted/refracted graphite glass panels and floating controls drawn by
//! `rune-fx` through [`crate::gfx`], restrained chrome/gunmetal accents and crisp
//! text on top of every glass surface.

use rune::{
    Color, Cursor, Cx, El, ScrollSpec, TextEdit, col, el, hairline, row, spacer, text, text_input,
};

use crate::gfx;
use crate::model::{
    AlertDetail, CODE_FILTERS, CaseEntry, EventDetail, EventSummary, Gap, Health, Incident,
    IncidentDetail, Suppression, format_bytes, format_utc, format_utc_short, opt,
};
use crate::state::{
    EventKey, OutcomeFilter, Screen, State, Tab, scene_connection_error, scene_dashboard,
    scene_degraded, scene_event_detail, scene_events, scene_incident, scene_suppressions,
    scene_token,
};
use crate::theme::{
    BODY, BRAND, LABEL, MONO, MONO_SMALL, Palette, SECTION, SMALL, TITLE, alert_role_label,
    outcome_label, palette, severity_label, status_label, timeline_kind_label,
};

pub type SceneFn = fn(&mut State);

pub const SCENES: &[(&str, SceneFn)] = &[
    ("dashboard", scene_dashboard),
    ("incident", scene_incident),
    ("events", scene_events),
    ("event-detail", scene_event_detail),
    ("suppressions", scene_suppressions),
    ("degraded", scene_degraded),
    ("token", scene_token),
    ("connection-error", scene_connection_error),
];

// ---------- effect helpers ----------

fn fx(kind: u32, data: [f32; 4]) -> El {
    rune::effect(kind).effect_data(data)
}

/// A frosted glass surface pinned to its parent's box, behind later children.
fn glass_bg(style: f32, radius: f32, p: &Palette) -> El {
    fx(gfx::LENS, [style, 0.0, 0.0, 0.0])
        .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
        .radius(radius)
        .effect_backdrop(true)
        .effect_backdrop_bounded(true)
        .effect_bleed(28.0)
        .effect_fallback(p.surface)
        .effect_fallback_border(1.0, p.border)
}

fn fluted_divider(p: &Palette) -> El {
    fx(gfx::FLUTED, [5.0, 4.5, 0.35, 0.04])
        .w(10.0)
        .h_full()
        .radius(5.0)
        .effect_backdrop(true)
        .effect_backdrop_bounded(true)
        .effect_bleed(20.0)
        .effect_fallback(p.surface_raised)
}

fn glass_wrap(input: El, radius: f32, p: &Palette) -> El {
    el().w_full()
        .min_w(0.0)
        .shrink()
        .radius(radius)
        .child(glass_bg(gfx::LENS_FIELD, radius, p))
        .child(input)
}

pub fn view(state: &State, cx: &mut Cx<State>) -> El {
    let p = palette();
    let (width, height) = cx.window_size();
    let compact = width < 1080.0;
    let content = match state.screen {
        Screen::Gate => gate_view(state, &p),
        Screen::Connected => connected_view(state, &p, width, compact),
    };
    let mut root = col()
        .key("app")
        .w_full()
        .h_full()
        .fill(p.bg)
        .child(
            fx(gfx::MESH, [0.03, 0.08, 0.0, 0.0])
                .absolute(0.0, 0.0)
                .size(width, height)
                .radius(0.0),
        )
        .child(
            el().absolute(0.0, 0.0)
                .size(width, height)
                .fill(Color::TRANSPARENT)
                .linear_gradient(
                    std::f32::consts::PI,
                    [
                        (0.0, Color::TRANSPARENT),
                        (0.72, p.bg.alpha(0.42)),
                        (1.0, p.bg.alpha(0.72)),
                    ],
                ),
        );
    if state.screen == Screen::Gate {
        let slab = if compact { 190.0 } else { 320.0 };
        root = root
            .child(
                fx(gfx::FLUTED, [13.0, 10.0, 0.42, 0.06])
                    .absolute(width - slab, 0.0)
                    .size(slab, height)
                    .radius(0.0)
                    .effect_backdrop(true)
                    .effect_backdrop_bounded(true)
                    .effect_bleed(32.0)
                    .effect_fallback(p.surface),
            )
            .child(
                el().absolute(width - slab, 0.0)
                    .size(1.0, height)
                    .fill(p.accent.alpha(0.12)),
            );
    }
    root.child(top_bar(state, &p, compact)).child(content)
}

// ---------- shared widgets ----------

fn button(key: impl Into<String>, label: impl Into<String>, primary: bool, p: &Palette) -> El {
    let key = key.into();
    let label = label.into();
    let mut button = el()
        .key(key)
        .role("button")
        .label(label.clone())
        .focusable(true)
        .focus_ring(2.0, 2.0, p.accent)
        .cursor(Cursor::Pointer)
        .h(34.0)
        .px(14.0)
        .center()
        .radius(11.0);
    if primary {
        button = button
            .fill(p.primary)
            .border(1.0, Color::TRANSPARENT)
            .shadow(4.0, 14.0, p.bg.alpha(0.45))
            .hover_fill(p.primary_hover)
            .press_fill(p.primary_press)
            .child(
                fx(gfx::CHROME, [gfx::CHROME_GUNMETAL, 1.15, 0.25, 1.0])
                    .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
                    .radius(11.0)
                    .effect_fallback_border(1.0, p.accent),
            )
            .child(text(label).font(LABEL).color(p.text));
    } else {
        button = button
            .fill(p.control)
            .border_gradient(1.0, p.border_strong, p.border)
            .shadow(3.0, 10.0, p.bg.alpha(0.25))
            .hover_fill(p.hover)
            .press_fill(p.press)
            .child(text(label).font(LABEL).color(p.text));
    }
    button
}

fn ghost_button(key: impl Into<String>, label: impl Into<String>, p: &Palette) -> El {
    let key = key.into();
    let label = label.into();
    el().key(key)
        .role("button")
        .label(label.clone())
        .focusable(true)
        .focus_ring(2.0, 2.0, p.accent)
        .cursor(Cursor::Pointer)
        .h(34.0)
        .px(12.0)
        .center()
        .radius(11.0)
        .fill(Color::TRANSPARENT)
        .border(1.0, p.border)
        .hover_fill(p.hover)
        .press_fill(p.press)
        .child(text(label).font(LABEL).color(p.text_secondary))
}

fn badge(label: impl Into<String>, color: Color, soft: Color) -> El {
    let label = label.into();
    row()
        .w_fit()
        .px(8.0)
        .py(2.5)
        .radius(8.0)
        .fill(soft)
        .border(1.0, color.alpha(0.30))
        .child(text(label).font(LABEL).color(color))
}

fn banner(key: &'static str, message: &str, tone: Color, soft: Color, role: &'static str) -> El {
    col()
        .key(key)
        .role(role)
        .label(message)
        .w_full()
        .padding(11.0)
        .radius(12.0)
        .fill(soft)
        .border(1.0, tone.alpha(0.35))
        .child(text(message).font(SMALL).color(tone).w_full().wrap())
}

fn panel_title(title: &str, meta: Option<&str>, p: &Palette) -> El {
    col()
        .gap(3.0)
        .w_full()
        .shrink()
        .child(
            text(title)
                .role("heading")
                .level(2)
                .font(SECTION)
                .color(p.text),
        )
        .children(meta.map(|m| text(m).font(SMALL).color(p.text_muted).w_full().wrap()))
}

fn field_label(label: &str, p: &Palette) -> El {
    text(label).font(LABEL).color(p.text_secondary)
}

fn text_field<F>(
    key: &'static str,
    label: &str,
    edit: &TextEdit,
    placeholder: &str,
    p: &Palette,
    single_line: bool,
    accessor: F,
) -> El
where
    F: for<'a> Fn(&'a mut State) -> &'a mut TextEdit + 'static,
{
    let mut input = text_input(edit, SMALL)
        .key(key)
        .label(label)
        .placeholder(placeholder, p.text_muted)
        .color(p.text)
        .w_full()
        .min_w(0.0)
        .shrink()
        .radius(10.0)
        .fill(Color::TRANSPARENT)
        .border(1.0, p.border)
        .focus_ring(2.0, 1.0, p.accent)
        .on_edit(accessor);
    input = if single_line {
        input.single_line().h(34.0).px(10.0)
    } else {
        input.min_h(76.0).padding(10.0)
    };
    col()
        .w_full()
        .gap(5.0)
        .min_w(0.0)
        .child(field_label(label, p))
        .child(glass_wrap(input, 10.0, p))
}

fn labelled_single<F>(
    key: &'static str,
    label: &str,
    edit: &TextEdit,
    placeholder: &str,
    p: &Palette,
    accessor: F,
) -> El
where
    F: for<'a> Fn(&'a mut State) -> &'a mut TextEdit + 'static,
{
    text_field(key, label, edit, placeholder, p, true, accessor)
}

// ---------- top bar ----------

fn brand(p: &Palette, show_subtitle: bool) -> El {
    row()
        .gap(10.0)
        .items_center()
        .shrink()
        .child(
            el().size(32.0, 32.0)
                .radius(10.0)
                .center()
                .child(
                    fx(gfx::CHROME, [gfx::CHROME_COOL, 0.0, 0.35, 1.0])
                        .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
                        .radius(10.0)
                        .effect_fallback(p.accent),
                )
                .child(text("S").font(BRAND).color(p.accent_fg)),
        )
        .child(
            col()
                .gap(0.0)
                .shrink()
                .child(text("Sentinel").font(BRAND).color(p.text))
                .children(
                    show_subtitle.then(|| text("Consola local").font(SMALL).color(p.text_muted)),
                ),
        )
}

fn top_bar(s: &State, p: &Palette, compact: bool) -> El {
    let radius = 18.0;
    let mut bar = row()
        .key("top-bar")
        .w_full()
        .h(58.0)
        .px(if compact { 12.0 } else { 14.0 })
        .gap(if compact { 10.0 } else { 12.0 })
        .items_center()
        .radius(radius)
        .fill(Color::TRANSPARENT)
        .shadow(16.0, 44.0, p.bg.alpha(0.55))
        .shadow_outside()
        .child(glass_bg(gfx::LENS_PANEL, radius, p))
        .child(brand(p, !compact));
    if s.screen == Screen::Connected {
        let mut nav = row()
            .key("main-nav")
            .role("tablist")
            .label("Secciones")
            .gap(3.0)
            .items_center()
            .h(38.0)
            .px(4.0)
            .radius(14.0)
            .fill(p.bg.alpha(0.24))
            .border(1.0, p.border);
        for tab in [Tab::Incidents, Tab::Events, Tab::Suppressions] {
            let active = s.tab == tab;
            let key = match tab {
                Tab::Incidents => "tab-incidents",
                Tab::Events => "tab-events",
                Tab::Suppressions => "tab-suppressions",
            };
            let mut tab_el = el()
                .key(key)
                .role("tab")
                .label(tab.label())
                .checked(active)
                .focusable(true)
                .focus_ring(2.0, 2.0, p.accent)
                .cursor(Cursor::Pointer)
                .h(30.0)
                .px(if compact { 10.0 } else { 13.0 })
                .center()
                .radius(11.0)
                .fill(Color::TRANSPARENT)
                .hover_fill(if active { Color::TRANSPARENT } else { p.hover })
                .press_fill(p.press)
                .on_press(move |s: &mut State| s.set_tab(tab));
            if active {
                tab_el = tab_el.child(glass_bg(gfx::LENS_PILL, 11.0, p)).child(
                    fx(gfx::CHROME, [gfx::CHROME_GUNMETAL, 0.9, 0.18, 1.0])
                        .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
                        .radius(11.0)
                        .effect_fallback_border(1.0, p.accent.alpha(0.5)),
                );
            }
            nav = nav.child(tab_el.child(text(tab.label()).font(LABEL).color(if active {
                p.text
            } else {
                p.text_secondary
            })));
        }
        let (status_text, tone, soft) = connection_pill(s, p);
        let auto_on = s.auto_refresh;
        let refresh_label = if s.refreshing {
            "Actualizando…"
        } else {
            "Actualizar"
        };
        bar = bar
            .child(nav)
            .child(spacer())
            .child(
                row()
                    .key("connection-pill")
                    .role("status")
                    .label(format!("Estado de conexión: {status_text}"))
                    .w_fit()
                    .h(28.0)
                    .px(10.0)
                    .gap(6.0)
                    .items_center()
                    .radius(14.0)
                    .fill(soft)
                    .border_gradient(1.0, tone.alpha(0.45), tone.alpha(0.18))
                    .child(el().size(7.0, 7.0).radius(3.5).fill(tone))
                    .child(text(status_text).font(LABEL).color(tone)),
            )
            .child(
                el().key("auto-refresh")
                    .role("checkbox")
                    .label("Auto 5 s")
                    .checked(auto_on)
                    .focusable(true)
                    .focus_ring(2.0, 2.0, p.accent)
                    .cursor(Cursor::Pointer)
                    .h(32.0)
                    .px(10.0)
                    .gap(6.0)
                    .center_y()
                    .radius(10.0)
                    .fill(if auto_on {
                        p.accent_soft
                    } else {
                        Color::TRANSPARENT
                    })
                    .border(
                        1.0,
                        if auto_on {
                            p.accent.alpha(0.35)
                        } else {
                            p.border
                        },
                    )
                    .hover_fill(p.hover)
                    .press_fill(p.press)
                    .on_press(|s: &mut State| s.auto_refresh = !s.auto_refresh)
                    .child(
                        el().size(11.0, 11.0)
                            .radius(3.5)
                            .fill(if auto_on { p.accent } else { p.surface_raised })
                            .border(1.0, if auto_on { p.accent } else { p.border_strong }),
                    )
                    .child(text("Auto 5 s").font(LABEL).color(p.text_secondary)),
            )
            .child(button("refresh", refresh_label, false, p).on_press(|s: &mut State| s.refresh()))
            .child(
                ghost_button(
                    "disconnect",
                    if compact { "Token" } else { "Cambiar token" },
                    p,
                )
                .on_press(|s: &mut State| s.disconnect()),
            );
    } else {
        bar = bar
            .child(spacer())
            .child(text("Consola nativa").font(SMALL).color(p.text_muted));
    }
    col()
        .key("top-bar-wrap")
        .w_full()
        .px(16.0)
        .pt(14.0)
        .child(bar)
}

fn connection_pill(s: &State, p: &Palette) -> (String, Color, Color) {
    if s.refreshing && s.health.is_none() {
        ("Conectando…".to_string(), p.info, p.info_soft)
    } else if s.last_refresh_error.is_some() {
        ("Sin conexión".to_string(), p.danger, p.danger_soft)
    } else if let Some(health) = &s.health {
        if health.degraded_reason.is_some() || health.open_gaps > 0 {
            ("Degradado".to_string(), p.warning, p.warning_soft)
        } else {
            ("Conectado".to_string(), p.success, p.success_soft)
        }
    } else {
        ("Conectando…".to_string(), p.info, p.info_soft)
    }
}

// ---------- connection gate ----------

fn gate_view(s: &State, p: &Palette) -> El {
    let token_input = text_input(&s.token_field, SMALL)
        .key("gate-token")
        .label("Token Bearer")
        .placeholder("Pega el token de sentinel.db.token", p.text_muted)
        .color(p.text)
        .single_line()
        .w_full()
        .h(36.0)
        .px(10.0)
        .radius(10.0)
        .fill(Color::TRANSPARENT)
        .border(1.0, p.border)
        .focus_ring(2.0, 1.0, p.accent)
        .on_edit(|s: &mut State| &mut s.token_field);
    let card = col()
        .key("gate-card")
        .w_full()
        .max_w(560.0)
        .gap(16.0)
        .padding(28.0)
        .radius(24.0)
        .fill(Color::TRANSPARENT)
        .shadow(28.0, 70.0, p.bg.alpha(0.62))
        .shadow_outside()
        .child(glass_bg(gfx::LENS_STRONG, 24.0, p))
        .child(
            row()
                .gap(12.0)
                .items_center()
                .child(
                    el().size(38.0, 38.0)
                        .radius(12.0)
                        .center()
                        .child(
                            fx(gfx::CHROME, [gfx::CHROME_COOL, 0.0, 0.35, 1.0])
                                .pin(Some(0.0), Some(0.0), Some(0.0), Some(0.0))
                                .radius(12.0)
                                .effect_fallback(p.accent),
                        )
                        .child(text("S").font(BRAND).color(p.accent_fg)),
                )
                .child(
                    col().gap(1.0).child(
                        text("Conectar con Sentinel")
                            .role("heading")
                            .level(1)
                            .font(TITLE)
                            .color(p.text),
                    )
                    .child(
                        text("Consola nativa de analista")
                            .font(LABEL)
                            .color(p.accent),
                    ),
                ),
        )
        .child(
            text("La consola nativa consume la API loopback de sentinel-api con un token Bearer. El token solo se mantiene en memoria y no se escribe en disco.")
                .font(SMALL)
                .color(p.text_secondary)
                .w_full()
                .wrap(),
        )
        .children(
            s.gate_error
                .as_deref()
                .map(|message| banner("gate-error", message, p.danger, p.danger_soft, "alert")),
        )
        .children(
            s.gate_notice
                .as_deref()
                .map(|message| banner("gate-notice", message, p.info, p.info_soft, "status")),
        )
        .child(labelled_single(
            "gate-url",
            "URL de la API",
            &s.url_field,
            "http://127.0.0.1:8787",
            p,
            |s: &mut State| &mut s.url_field,
        ))
        .child(
            col()
                .w_full()
                .gap(5.0)
                .child(field_label("Token Bearer", p))
                .child(glass_wrap(token_input, 10.0, p)),
        )
        .child(
            row()
                .w_full()
                .gap(10.0)
                .items_center()
                .child(button("gate-connect", "Conectar", true, p).on_press(|s: &mut State| {
                    s.connect_from_gate()
                }))
                .child(
                    text("La URL debe ser loopback (127.0.0.1, ::1 o localhost).")
                        .font(SMALL)
                        .color(p.text_muted)
                        .shrink()
                        .truncate(),
                ),
        )
        .child(
            text("La API imprime una URL de un solo uso al arrancar y el token vive en <database>.token (modo 0600). También puedes usar --token-file o la variable SENTINEL_TOKEN.")
                .font(SMALL)
                .color(p.text_muted)
                .w_full()
                .wrap(),
        );
    col()
        .key("gate-page")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .center()
        .padding(24.0)
        .scroll(ScrollSpec::default())
        .child(card)
}

// ---------- connected layout ----------

fn connected_view(s: &State, p: &Palette, width: f32, compact: bool) -> El {
    let content = match s.tab {
        Tab::Incidents => incidents_view(s, p, width, compact),
        Tab::Events => events_view(s, p, width, compact),
        Tab::Suppressions => suppressions_view(s, p, width, compact),
    };
    col()
        .key("connected")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .child(health_section(s, p, compact))
        .children((!s.gaps.is_empty()).then(|| gaps_section(s, p)))
        .children(s.last_refresh_error.as_deref().map(|message| {
            row().w_full().px(16.0).pt(6.0).child(banner(
                "refresh-error",
                message,
                p.danger,
                p.danger_soft,
                "alert",
            ))
        }))
        .child(content)
}

fn health_section(s: &State, p: &Palette, compact: bool) -> El {
    let inner = match &s.health {
        Some(health) => health_panel(health, p, compact),
        None => col()
            .key("health-loading")
            .role("status")
            .w_full()
            .padding(if compact { 12.0 } else { 16.0 })
            .radius(18.0)
            .fill(Color::TRANSPARENT)
            .shadow(14.0, 36.0, p.bg.alpha(0.35))
            .shadow_outside()
            .child(glass_bg(gfx::LENS_PANEL, 18.0, p))
            .gap(6.0)
            .child(
                text("Salud del colector")
                    .role("heading")
                    .level(2)
                    .font(SECTION)
                    .color(p.text),
            )
            .child(
                text("Cargando el estado del colector…")
                    .font(SMALL)
                    .color(p.text_secondary),
            ),
    };
    col()
        .key("health-section")
        .w_full()
        .px(16.0)
        .pt(if compact { 9.0 } else { 12.0 })
        .pb(if compact { 4.0 } else { 6.0 })
        .child(inner)
}

fn health_panel(health: &Health, p: &Palette, compact: bool) -> El {
    let (status_text, tone, soft) = if health.degraded_reason.is_some() || health.open_gaps > 0 {
        ("Degradado", p.warning, p.warning_soft)
    } else {
        ("Saludable", p.success, p.success_soft)
    };
    let last_record = health
        .last_record_id
        .map(|value| value.to_string())
        .unwrap_or_else(|| "—".to_string());
    let degraded = health
        .degraded_reason
        .clone()
        .unwrap_or_else(|| "Ninguna".to_string());
    let degraded_color = if health.degraded_reason.is_some() {
        p.warning
    } else {
        p.text
    };
    let gaps_color = if health.open_gaps > 0 {
        p.warning
    } else {
        p.text
    };
    let metrics = row()
        .key("health-metrics")
        .w_full()
        .flex_wrap()
        .gap(if compact { 12.0 } else { 16.0 })
        .children([
            metric(
                "metric-source",
                "Fuente",
                health.source.clone(),
                true,
                p.text,
                p,
            ),
            metric(
                "metric-generation",
                "Generación",
                health.generation.clone(),
                true,
                p.text,
                p,
            ),
            metric(
                "metric-last-record",
                "Último registro",
                last_record,
                true,
                p.text,
                p,
            ),
            metric(
                "metric-facts",
                "Hechos almacenados",
                health.fact_count.to_string(),
                true,
                p.text,
                p,
            ),
            metric(
                "metric-raw-bytes",
                "Bytes crudos",
                format_bytes(health.raw_bytes),
                true,
                p.text,
                p,
            ),
            metric(
                "metric-open-gaps",
                "Brechas abiertas",
                health.open_gaps.to_string(),
                true,
                gaps_color,
                p,
            ),
            metric(
                "metric-degraded",
                "Degradación",
                degraded,
                true,
                degraded_color,
                p,
            ),
            metric(
                "metric-server-time",
                "Hora servidor",
                format_utc(&health.server_time),
                true,
                p.text_secondary,
                p,
            ),
            metric(
                "metric-version",
                "Versión API",
                health.version.clone(),
                true,
                p.text_secondary,
                p,
            ),
        ]);
    col()
        .key("health-panel")
        .role("region")
        .label("Salud del colector")
        .w_full()
        .padding(if compact { 12.0 } else { 16.0 })
        .gap(if compact { 9.0 } else { 12.0 })
        .radius(18.0)
        .fill(Color::TRANSPARENT)
        .shadow(14.0, 36.0, p.bg.alpha(0.35))
        .shadow_outside()
        .child(glass_bg(gfx::LENS_PANEL, 18.0, p))
        .child(
            row()
                .w_full()
                .gap(12.0)
                .items_center()
                .child(
                    text("Salud del colector")
                        .role("heading")
                        .level(2)
                        .font(SECTION)
                        .color(p.text),
                )
                .child(spacer())
                .child(
                    row()
                        .w_fit()
                        .h(26.0)
                        .px(10.0)
                        .gap(6.0)
                        .items_center()
                        .radius(13.0)
                        .fill(soft)
                        .border_gradient(1.0, tone.alpha(0.42), tone.alpha(0.16))
                        .child(el().size(7.0, 7.0).radius(3.5).fill(tone))
                        .child(text(status_text).font(LABEL).color(tone)),
                ),
        )
        .child(metrics)
}

fn metric(
    key: &'static str,
    label: &'static str,
    value: String,
    mono: bool,
    color: Color,
    p: &Palette,
) -> El {
    col()
        .key(key)
        .gap(2.0)
        .min_w(112.0)
        .shrink()
        .child(text(label).font(LABEL).color(p.text_muted))
        .child(
            text(value)
                .font(if mono { MONO } else { SMALL })
                .color(color)
                .truncate(),
        )
}

fn gaps_section(s: &State, p: &Palette) -> El {
    let open = s
        .gaps
        .iter()
        .filter(|gap| gap.recovered_at.is_none())
        .count();
    let mut list = col().w_full().gap(5.0);
    for gap in &s.gaps {
        list = list.child(gap_row(gap, p));
    }
    col()
        .key("gaps-section")
        .w_full()
        .px(16.0)
        .pt(4.0)
        .pb(6.0)
        .child(
            col()
                .key("gaps-panel")
                .role("region")
                .label("Brechas de recolección")
                .w_full()
                .padding(16.0)
                .gap(10.0)
                .radius(18.0)
                .fill(Color::TRANSPARENT)
                .shadow(14.0, 36.0, p.bg.alpha(0.35))
                .shadow_outside()
                .child(glass_bg(gfx::LENS_PANEL, 18.0, p))
                .child(
                    row()
                        .w_full()
                        .gap(10.0)
                        .items_center()
                        .child(
                            text("Brechas de recolección")
                                .role("heading")
                                .level(2)
                                .font(SECTION)
                                .color(p.text),
                        )
                        .child(spacer())
                        .child(badge(
                            format!("{open} abiertas · {} total", s.gaps.len()),
                            p.warning,
                            p.warning_soft,
                        )),
                )
                .child(
                    text("Periodos sin lectura continua del canal. Revisa la cobertura antes de confiar en el rango.")
                        .font(SMALL)
                        .color(p.text_muted)
                        .w_full()
                        .wrap(),
                )
                .child(list),
        )
}

fn gap_row(gap: &Gap, p: &Palette) -> El {
    let recovered = gap.recovered_at.is_some();
    let loss = gap
        .lower_bound
        .map(|value| format!("pérdida ≥ {value}"))
        .unwrap_or_else(|| "pérdida desconocida".to_string());
    let last_good = gap
        .last_good_record_id
        .map(|value| format!("último registro bueno {value}"))
        .unwrap_or_else(|| "sin registro bueno".to_string());
    row()
        .key(format!("gap-{}", gap.id))
        .w_full()
        .gap(12.0)
        .items_center()
        .flex_wrap()
        .padding(10.0)
        .radius(12.0)
        .fill(p.card)
        .border(1.0, p.border)
        .child(badge(gap.reason.clone(), p.warning, p.warning_soft))
        .child(
            text(format!(
                "{} · {} · {} · {}",
                gap.generation,
                format_utc(&gap.observed_at),
                last_good,
                loss
            ))
            .font(MONO_SMALL)
            .color(p.text_secondary)
            .shrink()
            .truncate(),
        )
        .child(spacer())
        .child(badge(
            if recovered { "Recuperada" } else { "Abierta" },
            if recovered { p.success } else { p.danger },
            if recovered {
                p.success_soft
            } else {
                p.danger_soft
            },
        ))
}

// ---------- incidents ----------

fn incident_severity_badge(incident: &Incident, p: &Palette) -> El {
    let (color, soft) = p.severity_colors(&incident.severity);
    badge(
        format!(
            "{} · {}",
            severity_label(&incident.severity),
            incident.risk_score
        ),
        color,
        soft,
    )
}

fn status_badge(status: &str, p: &Palette) -> El {
    let (color, soft) = p.severity_colors(status);
    badge(status_label(status), color, soft)
}

fn incident_row(incident: &Incident, selected: bool, p: &Palette) -> El {
    let id = incident.id;
    let mut row_el = col()
        .key(format!("incident-row-{id}"))
        .role("option")
        .label(format!(
            "Incidente {id}, {} en {} cuenta {}, riesgo {}, estado {}",
            severity_label(&incident.severity),
            incident.host,
            incident.account,
            incident.risk_score,
            status_label(&incident.status)
        ))
        .checked(selected)
        .focusable(true)
        .press_on_return()
        .focus_ring(2.0, 1.0, p.accent)
        .cursor(Cursor::Pointer)
        .w_full()
        .gap(6.0)
        .padding(12.0)
        .radius(14.0)
        .fill(if selected { Color::TRANSPARENT } else { p.card })
        .border(
            1.0,
            if selected {
                Color::TRANSPARENT
            } else {
                p.border
            },
        )
        .hover_fill(if selected {
            Color::TRANSPARENT
        } else {
            p.hover
        })
        .press_fill(p.press)
        .on_press(move |s: &mut State| s.select_incident(id));
    if selected {
        row_el = row_el.child(glass_bg(gfx::LENS_CARD, 14.0, p)).child(
            el().pin(Some(0.0), Some(12.0), None, Some(12.0))
                .w(2.5)
                .radius(1.25)
                .fill(p.accent),
        );
    }
    row_el
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(incident_severity_badge(incident, p))
                .child(spacer())
                .child(
                    text(status_label(&incident.status))
                        .font(LABEL)
                        .color(p.severity_colors(&incident.status).0),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(6.0)
                .items_center()
                .child(
                    text(incident.host.clone())
                        .font(BODY)
                        .color(p.text)
                        .truncate(),
                )
                .child(text("·").font(SMALL).color(p.text_muted))
                .child(
                    text(incident.account.clone())
                        .font(BODY)
                        .color(p.text_secondary)
                        .truncate(),
                ),
        )
        .child(
            text(format!(
                "{} alerta(s) · revisión {} · {}",
                incident.alert_count,
                incident.revision,
                format_utc_short(&incident.updated_at)
            ))
            .font(SMALL)
            .color(p.text_muted)
            .w_full()
            .truncate(),
        )
}

fn incidents_view(s: &State, p: &Palette, width: f32, compact: bool) -> El {
    let _ = width;
    let pane_w = if compact { 304.0 } else { 380.0 };
    let mut list = col()
        .key("incident-list")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .padding(8.0)
        .gap(5.0);
    if s.incidents.is_empty() {
        list = list.child(empty_state(
            "incidents-empty",
            "Sin incidentes",
            "La API no devolvió incidentes recientes para este colector.",
            p,
        ));
    } else {
        for incident in &s.incidents {
            list = list.child(incident_row(
                incident,
                s.selected_incident == Some(incident.id),
                p,
            ));
        }
    }
    let left = col()
        .key("incident-list-pane")
        .role("region")
        .label("Incidentes")
        .w(pane_w)
        .h_full()
        .min_h(0.0)
        .radius(20.0)
        .fill(Color::TRANSPARENT)
        .shadow(16.0, 40.0, p.bg.alpha(0.35))
        .shadow_outside()
        .child(glass_bg(gfx::LENS_PANEL, 20.0, p))
        .child(
            col()
                .w_full()
                .padding(16.0)
                .pb(8.0)
                .gap(4.0)
                .child(panel_title(
                    "Incidentes",
                    Some("Selecciona un caso para revisar alertas, evidencia y cronología."),
                    p,
                )),
        )
        .child(list);

    let right = incident_detail_pane(s, p);
    row()
        .key("incidents-view")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .gap(14.0)
        .px(16.0)
        .pt(8.0)
        .pb(14.0)
        .child(left)
        .child(fluted_divider(p))
        .child(right)
}

fn empty_state(key: &'static str, title: &str, body: &str, p: &Palette) -> El {
    col()
        .key(key)
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .center()
        .gap(6.0)
        .padding(20.0)
        .child(text(title).font(SECTION).color(p.text_secondary).wrap())
        .child(
            text(body)
                .font(SMALL)
                .color(p.text_muted)
                .max_w(380.0)
                .wrap(),
        )
}

fn incident_detail_pane(s: &State, p: &Palette) -> El {
    let mut pane = col()
        .key("incident-detail-pane")
        .role("region")
        .label("Detalle del incidente")
        .grow(1.0)
        .shrink()
        .h_full()
        .min_h(0.0)
        .min_w(0.0)
        .radius(20.0)
        .fill(Color::TRANSPARENT)
        .shadow(16.0, 40.0, p.bg.alpha(0.35))
        .shadow_outside()
        .child(glass_bg(gfx::LENS_PANEL, 20.0, p));
    if let Some(detail) = &s.incident_detail {
        let mut scroll = col()
            .key("incident-detail-scroll")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .scroll(ScrollSpec::default())
            .padding(18.0)
            .gap(16.0);
        scroll = scroll
            .child(incident_header(detail, s, p))
            .child(
                col()
                    .w_full()
                    .gap(10.0)
                    .child(section_heading(
                        "Alertas",
                        Some(&format!("{} alerta(s) agrupada(s)", detail.alerts.len())),
                        p,
                    ))
                    .children(detail.alerts.iter().map(|alert| alert_card(alert, p))),
            )
            .child(
                col()
                    .w_full()
                    .gap(8.0)
                    .child(section_heading(
                        "Cronología",
                        Some("Historial append-only del expediente"),
                        p,
                    ))
                    .children(detail.timeline.iter().map(|entry| timeline_row(entry, p))),
            )
            .child(note_composer(s, p));
        pane = pane.child(scroll);
    } else if s.incident_loading {
        pane = pane.child(
            col()
                .key("incident-loading")
                .role("status")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .center()
                .gap(8.0)
                .child(
                    text("Cargando incidente…")
                        .font(BODY)
                        .color(p.text_secondary),
                ),
        );
    } else if let Some(error) = &s.incident_error {
        let retry_id = s.selected_incident;
        pane = pane.child(
            col()
                .key("incident-error-pane")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .padding(18.0)
                .gap(10.0)
                .child(banner(
                    "incident-error",
                    error,
                    p.danger,
                    p.danger_soft,
                    "alert",
                ))
                .children(retry_id.map(|id| {
                    button("incident-retry", "Reintentar", false, p)
                        .on_press(move |s: &mut State| s.select_incident(id))
                })),
        );
    } else {
        pane = pane.child(empty_state(
            "incident-detail-empty",
            "Selecciona un incidente",
            "Elige un caso de la lista para revisar sus alertas, la evidencia enlazada y la cronología de triage.",
            p,
        ));
    }
    pane
}

fn section_heading(title: &str, meta: Option<&str>, p: &Palette) -> El {
    row()
        .w_full()
        .gap(8.0)
        .items_center()
        .child(el().w(3.0).h(12.0).radius(1.5).fill(p.accent))
        .child(
            text(title.to_string())
                .role("heading")
                .level(3)
                .font(LABEL)
                .color(p.text_secondary),
        )
        .children(meta.map(|m| {
            text(m.to_string())
                .font(SMALL)
                .color(p.text_muted)
                .shrink()
                .truncate()
        }))
}

fn incident_header(detail: &IncidentDetail, s: &State, p: &Palette) -> El {
    let incident = &detail.incident;
    let mut header = col()
        .key("incident-header")
        .w_full()
        .gap(10.0)
        .padding(16.0)
        .radius(16.0)
        .fill(p.card)
        .border_gradient(1.0, p.border_strong, p.border)
        .child(
            row()
                .w_full()
                .gap(10.0)
                .items_center()
                .flex_wrap()
                .child(incident_severity_badge(incident, p))
                .child(
                    text(format!(
                        "#{} · {} / {}",
                        incident.id, incident.host, incident.account
                    ))
                    .role("heading")
                    .level(1)
                    .font(TITLE)
                    .color(p.text)
                    .shrink()
                    .truncate(),
                )
                .child(spacer())
                .child(status_badge(&incident.status, p)),
        )
        .child(
            row()
                .w_full()
                .gap(14.0)
                .flex_wrap()
                .child(meta_pair("Familia", &incident.rule_family, p))
                .child(meta_pair(
                    "Riesgo",
                    &format!("{}/100", incident.risk_score),
                    p,
                ))
                .child(meta_pair("Revisión", &incident.revision.to_string(), p))
                .child(meta_pair("Creado", &format_utc(&incident.created_at), p))
                .child(meta_pair(
                    "Actualizado",
                    &format_utc(&incident.updated_at),
                    p,
                )),
        )
        .child(hairline(p.border).w_full())
        .child(
            col()
                .w_full()
                .gap(7.0)
                .child(
                    text("Transición de estado")
                        .font(LABEL)
                        .color(p.text_secondary),
                )
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .items_end()
                        .flex_wrap()
                        .child(col().grow(1.0).min_w(180.0).shrink().child(labelled_single(
                            "transition-reason",
                            "Motivo",
                            &s.transition_reason,
                            "Obligatorio al reabrir",
                            p,
                            |s: &mut State| &mut s.transition_reason,
                        )))
                        .children(transition_buttons(incident, s.action_busy, p)),
                )
                .children(
                    (incident.status == "resolved" || incident.status == "closed").then(|| {
                        text("Reabrir un incidente resuelto o cerrado requiere un motivo.")
                            .font(SMALL)
                            .color(p.text_muted)
                    }),
                ),
        )
        .children(
            s.action_error
                .as_deref()
                .map(|message| banner("action-error", message, p.danger, p.danger_soft, "alert")),
        )
        .children(s.action_notice.as_deref().map(|message| {
            banner(
                "action-notice",
                message,
                p.success,
                p.success_soft,
                "status",
            )
        }));
    header = header.child(hairline(p.border).w_full());
    header
}

fn meta_pair(label: &str, value: &str, p: &Palette) -> El {
    row()
        .w_fit()
        .gap(5.0)
        .items_center()
        .child(text(label).font(LABEL).color(p.text_muted))
        .child(
            text(value.to_string())
                .font(MONO_SMALL)
                .color(p.text_secondary),
        )
}

fn transition_buttons(incident: &Incident, busy: bool, p: &Palette) -> Vec<El> {
    let mut buttons = Vec::new();
    let status = incident.status.as_str();
    let add = |buttons: &mut Vec<El>,
               key: &'static str,
               label: &'static str,
               target: &'static str,
               primary: bool| {
        let text_label = if busy {
            "Enviando…".to_string()
        } else {
            label.to_string()
        };
        let button = if primary {
            button(key, text_label, true, p)
        } else {
            button(key, text_label, false, p)
        };
        buttons.push(button.on_press(move |s: &mut State| s.transition_incident(target)));
    };
    match status {
        "open" => add(
            &mut buttons,
            "transition-investigating",
            "Iniciar investigación",
            "investigating",
            true,
        ),
        "investigating" => add(
            &mut buttons,
            "transition-resolved",
            "Resolver",
            "resolved",
            true,
        ),
        "resolved" => {
            add(&mut buttons, "transition-closed", "Cerrar", "closed", true);
            add(&mut buttons, "transition-open", "Reabrir", "open", false);
        }
        "closed" => add(&mut buttons, "transition-open", "Reabrir", "open", false),
        _ => {}
    }
    buttons
}

/// Builds the compact alert metadata line, omitting the source IP when absent.
fn alert_meta_line(alert: &AlertDetail) -> String {
    let a = &alert.alert;
    let mut parts = vec![format!("{} · {} / {}", a.rule_family, a.host, a.account)];
    let source_ip = a.source_ip.trim();
    if !source_ip.is_empty() {
        parts.push(format!("IP {source_ip}"));
    }
    let unit = if a.matched_count == 1 {
        "coincidencia"
    } else {
        "coincidencias"
    };
    parts.push(format!("{} {unit}", a.matched_count));
    parts.push(format!(
        "ventana {} — {}",
        format_utc_short(&a.window_start),
        format_utc_short(&a.window_end)
    ));
    parts.join(" · ")
}

fn alert_card(alert: &AlertDetail, p: &Palette) -> El {
    let a = &alert.alert;
    let (sev_color, sev_soft) = p.severity_colors(&a.risk_level);
    let mut evidence_list = col().w_full().gap(2.0);
    for link in &alert.evidence {
        let generation = link.generation.clone();
        let rec = link.record_id.clone();
        let role_label = alert_role_label(&link.role);
        let (role_color, role_soft) = if link.role == "trigger" {
            (p.accent, p.accent_soft)
        } else {
            (p.danger, p.danger_soft)
        };
        evidence_list = evidence_list.child(
            row()
                .key(format!("evidence-{}-{}", link.generation, link.record_id))
                .role("link")
                .label(format!(
                    "Abrir evento {} {} ({})",
                    link.generation, link.record_id, role_label
                ))
                .focusable(true)
                .press_on_return()
                .focus_ring(2.0, 1.0, p.accent)
                .cursor(Cursor::Pointer)
                .w_full()
                .gap(8.0)
                .items_center()
                .px(8.0)
                .py(6.0)
                .radius(10.0)
                .hover_fill(p.hover)
                .press_fill(p.press)
                .on_press(move |s: &mut State| s.open_evidence(&generation, &rec))
                .child(badge(role_label, role_color, role_soft))
                .child(
                    text(format!(
                        "{} · registro {} · {}",
                        link.generation,
                        link.record_id,
                        format_utc_short(&link.occurred_at)
                    ))
                    .font(MONO_SMALL)
                    .color(p.text_secondary)
                    .shrink()
                    .truncate(),
                )
                .child(spacer())
                .child(text("Abrir evento").font(LABEL).color(p.accent)),
        );
    }
    col()
        .key(format!("alert-{}", a.id))
        .w_full()
        .gap(9.0)
        .padding(14.0)
        .radius(16.0)
        .fill(p.card)
        .border_gradient(1.0, p.border_strong, p.border)
        .shadow(3.0, 12.0, p.bg.alpha(0.2))
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .flex_wrap()
                .child(
                    text(format!("{} v{}", a.rule_id, a.rule_version))
                        .font(MONO)
                        .color(p.text)
                        .shrink()
                        .truncate(),
                )
                .child(spacer())
                .child(badge(
                    format!("{} · {}", severity_label(&a.risk_level), a.risk_score),
                    sev_color,
                    sev_soft,
                )),
        )
        .child(
            text(alert_meta_line(alert))
                .font(SMALL)
                .color(p.text_secondary)
                .w_full()
                .wrap(),
        )
        .child(
            row()
                .w_full()
                .gap(14.0)
                .flex_wrap()
                .child(score_component("Impacto base", a.score.base_rule_impact, p))
                .child(score_component("Corroboración", a.score.corroboration, p))
                .child(score_component(
                    "Criticidad del activo",
                    a.score.asset_criticality,
                    p,
                ))
                .child(score_component("Total", a.score.total, p)),
        )
        .child(hairline(p.border).w_full())
        .child(text("Evidencia").font(LABEL).color(p.text_secondary))
        .child(evidence_list)
}

fn score_component(label: &str, value: u8, p: &Palette) -> El {
    col()
        .w_fit()
        .gap(1.0)
        .child(text(label.to_string()).font(SMALL).color(p.text_muted))
        .child(text(value.to_string()).font(MONO).color(p.text))
}

fn timeline_row(entry: &CaseEntry, p: &Palette) -> El {
    let (tone, soft) = match entry.kind.as_str() {
        "status" => (p.warning, p.warning_soft),
        "note" => (p.info, p.info_soft),
        _ => (p.accent, p.accent_soft),
    };
    let transition = match (&entry.old_value, &entry.new_value) {
        (Some(old), Some(new)) => Some(format!("{} → {}", status_label(old), status_label(new))),
        _ => None,
    };
    col()
        .key(format!("timeline-{}", entry.id))
        .w_full()
        .gap(5.0)
        .padding(11.0)
        .radius(13.0)
        .fill(p.card)
        .border(1.0, p.border)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .flex_wrap()
                .child(badge(timeline_kind_label(&entry.kind), tone, soft))
                .child(
                    text(entry.actor.clone())
                        .font(LABEL)
                        .color(p.text_secondary),
                )
                .children(
                    transition.map(|value| text(value).font(MONO_SMALL).color(p.text_secondary)),
                )
                .child(spacer())
                .child(
                    text(format_utc(&entry.at))
                        .font(MONO_SMALL)
                        .color(p.text_muted),
                ),
        )
        .children(entry.body.as_deref().map(|body| {
            text(body.to_string())
                .font(BODY)
                .color(p.text)
                .w_full()
                .wrap()
        }))
}

fn note_composer(s: &State, p: &Palette) -> El {
    let input = text_input(&s.note_input, SMALL)
        .key("note-input")
        .label("Nota de analista")
        .placeholder("Escribe una nota para el expediente…", p.text_muted)
        .color(p.text)
        .w_full()
        .min_h(76.0)
        .padding(10.0)
        .radius(10.0)
        .fill(Color::TRANSPARENT)
        .border(1.0, p.border)
        .focus_ring(2.0, 1.0, p.accent)
        .on_edit(|s: &mut State| &mut s.note_input);
    col()
        .key("note-composer")
        .w_full()
        .gap(8.0)
        .padding(14.0)
        .radius(16.0)
        .fill(p.card)
        .border_gradient(1.0, p.border_strong, p.border)
        .child(field_label("Añadir nota", p))
        .child(glass_wrap(input, 10.0, p))
        .child(
            row().w_full().justify_end().child(
                button(
                    "add-note",
                    if s.action_busy {
                        "Enviando…"
                    } else {
                        "Añadir nota"
                    },
                    true,
                    p,
                )
                .on_press(|s: &mut State| s.add_note()),
            ),
        )
}

// ---------- events ----------

fn events_view(s: &State, p: &Palette, width: f32, compact: bool) -> El {
    let _ = width;
    let pane_w = if compact { 370.0 } else { 470.0 };
    let mut filters = col()
        .key("event-filters")
        .w_full()
        .gap(if compact { 6.0 } else { 8.0 })
        .padding(if compact { 10.0 } else { 12.0 })
        .radius(16.0)
        .fill(p.card)
        .border(1.0, p.border)
        .child(field_label("Códigos", p))
        .child({
            let mut chips = row()
                .key("filter-codes")
                .role("group")
                .label("Códigos de evento")
                .w_full()
                .gap(5.0)
                .flex_wrap();
            for (index, (code, description)) in CODE_FILTERS.iter().enumerate() {
                let selected = s.code_filters[index];
                let label = format!("{code} · {description}");
                chips = chips.child(
                    el().key(format!("filter-code-{code}"))
                        .role("checkbox")
                        .label(label.clone())
                        .checked(selected)
                        .focusable(true)
                        .focus_ring(2.0, 1.0, p.accent)
                        .cursor(Cursor::Pointer)
                        .h(if compact { 26.0 } else { 28.0 })
                        .px(9.0)
                        .gap(6.0)
                        .center_y()
                        .radius(9.0)
                        .fill(if selected { p.accent_soft } else { p.control })
                        .border(
                            1.0,
                            if selected {
                                p.accent.alpha(0.45)
                            } else {
                                p.border
                            },
                        )
                        .hover_fill(if selected { p.accent_soft } else { p.hover })
                        .press_fill(p.press)
                        .on_press(move |s: &mut State| s.toggle_code(index))
                        .child(
                            el().size(11.0, 11.0)
                                .radius(3.5)
                                .fill(if selected { p.accent } else { p.surface_raised })
                                .border(1.0, if selected { p.accent } else { p.border_strong }),
                        )
                        .child(text(label).font(LABEL).color(if selected {
                            p.accent
                        } else {
                            p.text_secondary
                        })),
                );
            }
            chips
        })
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(field_label("Resultado", p))
                .child({
                    let mut radios = row()
                        .key("filter-outcomes")
                        .role("radiogroup")
                        .label("Resultado")
                        .gap(2.0)
                        .padding(2.0)
                        .radius(10.0)
                        .fill(p.bg.alpha(0.25));
                    for option in [
                        OutcomeFilter::All,
                        OutcomeFilter::Success,
                        OutcomeFilter::Failure,
                    ] {
                        let active = s.outcome_filter == option;
                        let key = match option {
                            OutcomeFilter::All => "filter-outcome-all",
                            OutcomeFilter::Success => "filter-outcome-success",
                            OutcomeFilter::Failure => "filter-outcome-failure",
                        };
                        radios = radios.child(
                            el().key(key)
                                .role("radio")
                                .label(option.label())
                                .checked(active)
                                .focusable(true)
                                .focus_ring(2.0, 1.0, p.accent)
                                .cursor(Cursor::Pointer)
                                .h(26.0)
                                .px(9.0)
                                .center()
                                .radius(8.0)
                                .fill(if active {
                                    p.accent_soft
                                } else {
                                    Color::TRANSPARENT
                                })
                                .border(
                                    1.0,
                                    if active {
                                        p.accent.alpha(0.4)
                                    } else {
                                        Color::TRANSPARENT
                                    },
                                )
                                .hover_fill(p.hover)
                                .press_fill(p.press)
                                .on_press(move |s: &mut State| s.set_outcome(option))
                                .child(text(option.label()).font(LABEL).color(if active {
                                    p.accent
                                } else {
                                    p.text_secondary
                                })),
                        );
                    }
                    radios
                }),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_start()
                .child(col().grow(1.0).min_w(0.0).child(labelled_single(
                    "filter-account",
                    "Cuenta",
                    &s.account_filter,
                    "j.doe",
                    p,
                    |s: &mut State| &mut s.account_filter,
                )))
                .child(col().grow(1.0).min_w(0.0).child(labelled_single(
                    "filter-source-ip",
                    "IP origen",
                    &s.source_ip_filter,
                    "203.0.113.45",
                    p,
                    |s: &mut State| &mut s.source_ip_filter,
                ))),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_start()
                .child(col().grow(1.0).min_w(0.0).child(labelled_single(
                    "filter-generation",
                    "Generación",
                    &s.generation_filter,
                    "linux-1",
                    p,
                    |s: &mut State| &mut s.generation_filter,
                )))
                .child(col().w(96.0).child(labelled_single(
                    "filter-limit",
                    "Límite",
                    &s.limit_filter,
                    "50",
                    p,
                    |s: &mut State| &mut s.limit_filter,
                ))),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .child(
                    button("apply-filters", "Aplicar filtros", true, p)
                        .on_press(|s: &mut State| s.apply_filters()),
                )
                .child(
                    button("clear-filters", "Limpiar", false, p)
                        .on_press(|s: &mut State| s.clear_filters()),
                )
                .children(
                    s.events_loading
                        .then(|| text("Cargando…").font(SMALL).color(p.text_muted)),
                ),
        );

    if let Some(error) = &s.events_error {
        filters = filters.child(banner(
            "events-error",
            error,
            p.danger,
            p.danger_soft,
            "alert",
        ));
    }

    let mut list = col()
        .key("events-list")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .padding(8.0)
        .gap(4.0);
    if s.events.is_empty() && s.events_loading {
        list = list.child(empty_state(
            "events-loading",
            "Cargando eventos",
            "Consultando /api/v1/events con los filtros actuales…",
            p,
        ));
    } else if s.events.is_empty() {
        list = list.child(empty_state(
            "events-empty",
            "Sin eventos",
            "No hay eventos para los filtros seleccionados. Ajusta los códigos, la cuenta o el rango.",
            p,
        ));
    } else {
        for event in &s.events {
            let selected = s.selected_event.as_ref().is_some_and(|key| {
                key.generation == event.generation && key.record_id == event.record_id
            });
            list = list.child(event_row(event, selected, p));
        }
    }

    let left = col()
        .key("events-list-pane")
        .role("region")
        .label("Eventos")
        .w(pane_w)
        .h_full()
        .min_h(0.0)
        .radius(20.0)
        .fill(Color::TRANSPARENT)
        .shadow(16.0, 40.0, p.bg.alpha(0.35))
        .shadow_outside()
        .child(glass_bg(gfx::LENS_PANEL, 20.0, p))
        .child(
            col()
                .w_full()
                .padding(16.0)
                .pb(8.0)
                .gap(8.0)
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .items_center()
                        .child(
                            text("Eventos")
                                .role("heading")
                                .level(2)
                                .font(SECTION)
                                .color(p.text),
                        )
                        .child(spacer())
                        .child(
                            text(format!("{} cargados", s.events.len()))
                                .font(SMALL)
                                .color(p.text_muted),
                        ),
                )
                .child(filters),
        )
        .child(list)
        .children(s.events_next_cursor.as_ref().map(|_| {
            row().w_full().padding(8.0).pt(0.0).justify_center().child(
                button("load-more", "Cargar más", false, p)
                    .on_press(|s: &mut State| s.load_more_events()),
            )
        }));

    row()
        .key("events-view")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .gap(14.0)
        .px(16.0)
        .pt(8.0)
        .pb(14.0)
        .child(left)
        .child(fluted_divider(p))
        .child(event_detail_pane(s, p))
}

fn event_row(event: &EventSummary, selected: bool, p: &Palette) -> El {
    let generation = event.generation.clone();
    let record_id = event.record_id.clone();
    let (outcome_color, outcome_soft) = p.outcome_colors(&event.outcome);
    let time = format_utc_short(&event.received_at);
    let mut row_el = col()
        .key(format!(
            "event-row-{}-{}",
            event.generation, event.record_id
        ))
        .role("option")
        .label(format!(
            "Evento {} {} cuenta {} host {} registro {}",
            event.code,
            outcome_label(&event.outcome),
            opt(&event.account),
            opt(&event.host),
            event.record_id
        ))
        .checked(selected)
        .focusable(true)
        .press_on_return()
        .focus_ring(2.0, 1.0, p.accent)
        .cursor(Cursor::Pointer)
        .w_full()
        .gap(5.0)
        .padding(11.0)
        .radius(14.0)
        .fill(if selected { Color::TRANSPARENT } else { p.card })
        .border(
            1.0,
            if selected {
                Color::TRANSPARENT
            } else {
                p.border
            },
        )
        .hover_fill(if selected {
            Color::TRANSPARENT
        } else {
            p.hover
        })
        .press_fill(p.press)
        .on_press(move |s: &mut State| s.select_event(&generation, &record_id));
    if selected {
        row_el = row_el.child(glass_bg(gfx::LENS_CARD, 14.0, p)).child(
            el().pin(Some(0.0), Some(12.0), None, Some(12.0))
                .w(2.5)
                .radius(1.25)
                .fill(p.accent),
        );
    }
    row_el
        .child(
            row()
                .w_full()
                .gap(7.0)
                .items_center()
                .child(text(time).font(MONO_SMALL).color(p.text_muted))
                .child(badge(event.code.clone(), outcome_color, outcome_soft))
                .child(
                    text(outcome_label(&event.outcome))
                        .font(LABEL)
                        .color(outcome_color),
                )
                .child(spacer())
                .child(
                    text(event.generation.clone())
                        .font(MONO_SMALL)
                        .color(p.text_muted)
                        .truncate(),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(7.0)
                .items_center()
                .child(
                    text(opt(&event.account))
                        .font(BODY)
                        .color(p.text)
                        .truncate(),
                )
                .child(text("·").font(SMALL).color(p.text_muted))
                .child(
                    text(opt(&event.source_ip))
                        .font(MONO_SMALL)
                        .color(p.text_secondary)
                        .shrink()
                        .truncate(),
                )
                .child(spacer())
                .child(
                    text(opt(&event.host))
                        .font(SMALL)
                        .color(p.text_muted)
                        .truncate(),
                ),
        )
}

fn event_detail_pane(s: &State, p: &Palette) -> El {
    let mut pane = col()
        .key("event-detail-pane")
        .role("region")
        .label("Detalle del evento")
        .grow(1.0)
        .shrink()
        .h_full()
        .min_h(0.0)
        .min_w(0.0)
        .radius(20.0)
        .fill(Color::TRANSPARENT)
        .shadow(16.0, 40.0, p.bg.alpha(0.35))
        .shadow_outside()
        .child(glass_bg(gfx::LENS_PANEL, 20.0, p));
    if let Some(detail) = &s.event_detail {
        let mut scroll = col()
            .key("event-detail-scroll")
            .w_full()
            .grow(1.0)
            .min_h(0.0)
            .scroll(ScrollSpec::default())
            .padding(18.0)
            .gap(12.0);
        scroll = scroll
            .child(event_header(detail, p))
            .child(hairline(p.border).w_full())
            .child(section_heading(
                "JSON normalizado",
                Some("Modelo v1 persistent en normalized_json"),
                p,
            ))
            .children(match &detail.normalized {
                Some(value) => {
                    let pretty =
                        serde_json::to_string_pretty(value).unwrap_or_else(|_| value.to_string());
                    Some(code_block("event-normalized", pretty, p))
                }
                None => Some(
                    text("Sin evento normalizado retenido para este registro.")
                        .font(SMALL)
                        .color(p.text_muted)
                        .w_full()
                        .wrap(),
                ),
            })
            .child(section_heading(
                "Evidencia original",
                Some("Payload crudo mientras la retención de 30 días lo conserve"),
                p,
            ));
        if detail.raw_expired {
            scroll = scroll.child(banner(
                "raw-expired",
                "El payload original expiró por retención. El resumen y el evento normalizado siguen disponibles.",
                p.warning,
                p.warning_soft,
                "note",
            ));
        } else if let Some(raw) = &detail.raw_xml {
            scroll = scroll.child(code_block("event-raw", raw.clone(), p));
        } else {
            scroll = scroll.child(
                text("Sin payload original para este registro.")
                    .font(SMALL)
                    .color(p.text_muted)
                    .w_full()
                    .wrap(),
            );
        }
        pane = pane.child(scroll);
    } else if s.event_detail_loading {
        pane = pane.child(
            col()
                .key("event-detail-loading")
                .role("status")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .center()
                .child(text("Cargando evento…").font(BODY).color(p.text_secondary)),
        );
    } else if let Some(error) = &s.event_detail_error {
        let retry_key = s.selected_event.clone();
        pane = pane.child(
            col()
                .key("event-detail-error-pane")
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .padding(18.0)
                .gap(10.0)
                .child(banner(
                    "event-detail-error",
                    error,
                    p.danger,
                    p.danger_soft,
                    "alert",
                ))
                .children(retry_key.map(|key: EventKey| {
                    button("event-retry", "Reintentar", false, p).on_press(move |s: &mut State| {
                        s.select_event(&key.generation, &key.record_id)
                    })
                })),
        );
    } else {
        pane = pane.child(empty_state(
            "event-detail-empty",
            "Selecciona un evento",
            "Elige una fila de la lista para revisar el resumen, el JSON normalizado y el payload original.",
            p,
        ));
    }
    pane
}

fn summary_cell(label: &str, value: String, mono: bool, p: &Palette) -> El {
    col()
        .min_w(150.0)
        .grow(1.0)
        .shrink()
        .gap(2.0)
        .child(text(label.to_string()).font(LABEL).color(p.text_muted))
        .child(
            text(value)
                .font(if mono { MONO_SMALL } else { SMALL })
                .color(p.text)
                .w_full()
                .wrap(),
        )
}

fn event_header(detail: &EventDetail, p: &Palette) -> El {
    let summary = &detail.summary;
    let (outcome_color, outcome_soft) = p.outcome_colors(&summary.outcome);
    col()
        .key("event-header")
        .w_full()
        .gap(10.0)
        .child(
            row()
                .w_full()
                .gap(10.0)
                .items_center()
                .flex_wrap()
                .child(
                    text(format!(
                        "Evento {} · {}",
                        summary.code,
                        outcome_label(&summary.outcome)
                    ))
                    .role("heading")
                    .level(1)
                    .font(TITLE)
                    .color(p.text)
                    .shrink()
                    .truncate(),
                )
                .child(spacer())
                .child(badge(
                    outcome_label(&summary.outcome),
                    outcome_color,
                    outcome_soft,
                )),
        )
        .child(
            text(summary.event_id.clone())
                .font(MONO_SMALL)
                .color(p.text_muted)
                .w_full()
                .wrap(),
        )
        .child(
            row()
                .w_full()
                .gap(12.0)
                .flex_wrap()
                .child(summary_cell(
                    "Ocurrió",
                    format_utc(&summary.occurred_at),
                    true,
                    p,
                ))
                .child(summary_cell(
                    "Recibido",
                    format_utc(&summary.received_at),
                    true,
                    p,
                ))
                .child(summary_cell("Host", opt(&summary.host), false, p))
                .child(summary_cell("Cuenta", opt(&summary.account), false, p))
                .child(summary_cell("IP origen", opt(&summary.source_ip), true, p))
                .child(summary_cell(
                    "Generación",
                    summary.generation.clone(),
                    true,
                    p,
                ))
                .child(summary_cell("Registro", summary.record_id.clone(), true, p))
                .children(
                    summary
                        .account_id
                        .as_ref()
                        .map(|value| summary_cell("Account ID", value.clone(), true, p)),
                )
                .children(
                    summary
                        .logon_type
                        .map(|value| summary_cell("Tipo de inicio", value.to_string(), true, p)),
                ),
        )
}

fn code_block(key: &'static str, content: String, p: &Palette) -> El {
    col()
        .key(key)
        .w_full()
        .radius(14.0)
        .fill(p.code_bg)
        .border_gradient(1.0, p.border, p.border)
        .padding(12.0)
        .scroll_x()
        .child(
            text(content)
                .font(MONO)
                .color(p.text)
                .nowrap()
                .selectable(true),
        )
}

// ---------- suppressions ----------

fn suppressions_view(s: &State, p: &Palette, width: f32, compact: bool) -> El {
    let _ = width;
    let pane_w = if compact { 318.0 } else { 370.0 };

    let mut rule_options = col()
        .key("sup-rules")
        .role("radiogroup")
        .label("Regla")
        .w_full()
        .gap(4.0);
    if s.rules.is_empty() {
        rule_options = rule_options.child(
            text("Sin reglas cargadas desde la API.")
                .font(SMALL)
                .color(p.text_muted)
                .wrap(),
        );
    }
    for (index, rule) in s.rules.iter().enumerate() {
        let active = s.sup_rule_idx == index;
        rule_options = rule_options.child(
            col()
                .key(format!("sup-rule-{index}"))
                .role("radio")
                .label(format!("{} ({})", rule.title, rule.id))
                .checked(active)
                .focusable(true)
                .focus_ring(2.0, 1.0, p.accent)
                .cursor(Cursor::Pointer)
                .w_full()
                .gap(3.0)
                .padding(9.0)
                .radius(11.0)
                .fill(if active { p.accent_soft } else { p.card })
                .border(
                    1.0,
                    if active {
                        p.accent.alpha(0.45)
                    } else {
                        p.border
                    },
                )
                .hover_fill(if active { p.accent_soft } else { p.hover })
                .press_fill(p.press)
                .on_press(move |s: &mut State| s.select_rule(index))
                .child(
                    text(rule.title.clone())
                        .font(LABEL)
                        .color(if active { p.accent } else { p.text })
                        .w_full()
                        .wrap(),
                )
                .child(
                    text(format!(
                        "{} · v{} · impacto base {}",
                        rule.id, rule.version, rule.base_impact
                    ))
                    .font(MONO_SMALL)
                    .color(p.text_muted)
                    .w_full()
                    .wrap(),
                ),
        );
    }

    let form = col()
        .key("suppression-form")
        .w_full()
        .padding(16.0)
        .gap(11.0)
        .child(panel_title(
            "Nueva supresión",
            Some("Excluye nuevas alertas de una regla y alcance opcional. No elimina alertas, evidencia ni cronología existentes."),
            p,
        ))
        .child(field_label("Regla", p))
        .child(rule_options)
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_start()
                .child(
                    col().grow(1.0).min_w(0.0).child(labelled_single(
                        "sup-host",
                        "Host (opcional)",
                        &s.sup_host,
                        "edge-01",
                        p,
                        |s: &mut State| &mut s.sup_host,
                    )),
                )
                .child(
                    col().grow(1.0).min_w(0.0).child(labelled_single(
                        "sup-account",
                        "Cuenta (opcional)",
                        &s.sup_account,
                        "j.doe",
                        p,
                        |s: &mut State| &mut s.sup_account,
                    )),
                ),
        )
        .child(labelled_single(
            "sup-reason",
            "Motivo",
            &s.sup_reason,
            "Ventana de mantenimiento",
            p,
            |s: &mut State| &mut s.sup_reason,
        ))
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_start()
                .child(
                    col().grow(1.0).min_w(0.0).child(labelled_single(
                        "sup-created-by",
                        "Creado por (opcional)",
                        &s.sup_created_by,
                        "analyst",
                        p,
                        |s: &mut State| &mut s.sup_created_by,
                    )),
                )
                .child(
                    col().grow(1.0).min_w(0.0).child(labelled_single(
                        "sup-expires",
                        "Expira (UTC RFC 3339)",
                        &s.sup_expires,
                        "2026-12-23T20:00:00Z",
                        p,
                        |s: &mut State| &mut s.sup_expires,
                    )),
                ),
        )
        .children(
            s.sup_form_error
                .as_deref()
                .map(|message| banner("sup-error", message, p.danger, p.danger_soft, "alert")),
        )
        .children(
            s.sup_notice
                .as_deref()
                .map(|message| banner("sup-notice", message, p.info, p.info_soft, "status")),
        )
        .child(
            row()
                .w_full()
                .justify_end()
                .child(
                    button(
                        "create-suppression",
                        if s.sup_busy { "Enviando…" } else { "Crear supresión" },
                        true,
                        p,
                    )
                    .on_press(|s: &mut State| s.create_suppression()),
                ),
        );

    let form_scroll = col()
        .key("suppression-form-pane")
        .role("region")
        .label("Nueva supresión")
        .w(pane_w)
        .h_full()
        .min_h(0.0)
        .radius(20.0)
        .fill(Color::TRANSPARENT)
        .shadow(16.0, 40.0, p.bg.alpha(0.35))
        .shadow_outside()
        .child(glass_bg(gfx::LENS_PANEL, 20.0, p))
        .scroll(ScrollSpec::default())
        .child(form);

    let active = s.suppressions.iter().filter(|item| item.active).count();
    let mut list = col()
        .key("suppressions-list")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .scroll(ScrollSpec::default())
        .padding(8.0)
        .gap(7.0);
    if s.suppressions.is_empty() {
        list = list.child(empty_state(
            "suppressions-empty",
            "Sin supresiones",
            "No hay supresiones registradas. Crea una ventana de mantenimiento desde el formulario.",
            p,
        ));
    } else {
        for item in &s.suppressions {
            list = list.child(suppression_row(item, s.sup_busy, p));
        }
    }
    let list_pane = col()
        .key("suppressions-list-pane")
        .role("region")
        .label("Supresiones")
        .grow(1.0)
        .shrink()
        .h_full()
        .min_h(0.0)
        .min_w(0.0)
        .radius(20.0)
        .fill(Color::TRANSPARENT)
        .shadow(16.0, 40.0, p.bg.alpha(0.35))
        .shadow_outside()
        .child(glass_bg(gfx::LENS_PANEL, 20.0, p))
        .child(
            col()
                .w_full()
                .padding(16.0)
                .pb(8.0)
                .gap(4.0)
                .child(
                    row()
                        .w_full()
                        .gap(8.0)
                        .items_center()
                        .child(
                            text("Supresiones")
                                .role("heading")
                                .level(2)
                                .font(SECTION)
                                .color(p.text),
                        )
                        .child(spacer())
                        .child(
                            text(format!("{active} activas · {} total", s.suppressions.len()))
                                .font(SMALL)
                                .color(p.text_muted),
                        ),
                )
                .child(
                    text(
                        "Estado calculado por la API: activa si no está revocada y aún no expiró.",
                    )
                    .font(SMALL)
                    .color(p.text_muted)
                    .w_full()
                    .wrap(),
                ),
        )
        .child(list);

    row()
        .key("suppressions-view")
        .w_full()
        .grow(1.0)
        .min_h(0.0)
        .gap(14.0)
        .px(16.0)
        .pt(8.0)
        .pb(14.0)
        .child(form_scroll)
        .child(fluted_divider(p))
        .child(list_pane)
}

fn suppression_row(item: &Suppression, busy: bool, p: &Palette) -> El {
    let (status_label_text, tone, soft) = if item.active {
        ("Activa", p.success, p.success_soft)
    } else if item.revoked_at.is_some() {
        ("Revocada", p.text_secondary, p.raised_soft())
    } else {
        ("Expirada", p.warning, p.warning_soft)
    };
    let id = item.id;
    let mut meta = format!(
        "Creada por {} · creada {} · expira {}",
        item.created_by,
        format_utc(&item.created_at),
        format_utc(&item.expires_at)
    );
    if let Some(revoked) = &item.revoked_at {
        meta.push_str(&format!(" · revocada {}", format_utc(revoked)));
    }
    col()
        .key(format!("suppression-{}", item.id))
        .w_full()
        .gap(7.0)
        .padding(13.0)
        .radius(16.0)
        .fill(p.card)
        .border_gradient(1.0, p.border_strong, p.border)
        .shadow(3.0, 12.0, p.bg.alpha(0.2))
        .child(
            row()
                .w_full()
                .gap(8.0)
                .items_center()
                .flex_wrap()
                .child(badge(status_label_text, tone, soft))
                .child(
                    text(item.rule_id.clone())
                        .font(MONO)
                        .color(p.text)
                        .shrink()
                        .truncate(),
                )
                .child(spacer())
                .children(item.active.then(|| {
                    button(
                        format!("revoke-{id}"),
                        if busy { "Revocando…" } else { "Revocar" },
                        false,
                        p,
                    )
                    .on_press(move |s: &mut State| s.revoke_suppression(id))
                })),
        )
        .child(
            text(format!(
                "Host: {} · Cuenta: {}",
                opt(&item.host),
                opt(&item.account)
            ))
            .font(SMALL)
            .color(p.text_secondary)
            .w_full()
            .wrap(),
        )
        .child(
            text(item.reason.clone())
                .font(BODY)
                .color(p.text)
                .w_full()
                .wrap(),
        )
        .child(
            text(meta)
                .font(MONO_SMALL)
                .color(p.text_muted)
                .w_full()
                .wrap(),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alert_metadata_includes_source_ip_when_present() {
        let alert = crate::demo::incident_detail().alerts.remove(0);
        assert_eq!(
            alert_meta_line(&alert),
            "authentication · edge-01 / j.doe · IP 203.0.113.45 · 5 coincidencias · ventana 12-22 19:07:39Z — 12-22 19:16:39Z"
        );
    }

    #[test]
    fn alert_metadata_omits_empty_source_ip_for_single_event_alerts() {
        let mut alert = crate::demo::incident_detail().alerts.remove(0);
        alert.alert.source_ip.clear();
        alert.alert.matched_count = 1;
        assert_eq!(
            alert_meta_line(&alert),
            "authentication · edge-01 / j.doe · 1 coincidencia · ventana 12-22 19:07:39Z — 12-22 19:16:39Z"
        );
        alert.alert.source_ip = "   ".into();
        assert_eq!(
            alert_meta_line(&alert),
            "authentication · edge-01 / j.doe · 1 coincidencia · ventana 12-22 19:07:39Z — 12-22 19:16:39Z"
        );
    }
}
