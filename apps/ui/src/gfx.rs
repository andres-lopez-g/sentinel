//! Rune compositor for the Sentinel liquid-glass console.
//!
//! Every `El::effect` slot in the view tree is one `rune-fx` layer: the mesh-gradient
//! backdrop, frosted/refracted glass panels (`LensParams`), fluted-glass rails
//! (`FlutedGlassParams`) and restrained liquid-metal chrome/gunmetal accents
//! (`LiquidMetalParams`). Glass slots read a backdrop copy taken at their place in
//! the painter stream and blur it with `blur_backdrop` before drawing.

use rune::compose::{Compositor, DeviceKey, Frame};
use rune::render::{EffectPhase, EffectSite, KIND_EFFECT};
use rune_fx::*;

use crate::state::State;

/// Effect slot marks (low 8 bits of `El::effect`).
pub const MESH: u32 = 1;
pub const LENS: u32 = 2;
pub const CHROME: u32 = 3;
pub const FLUTED: u32 = 4;

/// Glass styles for [`LENS`] effect data `[style, frost_mul, veil_mul, dispersion_mul]`.
pub const LENS_PANEL: f32 = 0.0;
pub const LENS_CARD: f32 = 1.0;
pub const LENS_PILL: f32 = 2.0;
pub const LENS_STRONG: f32 = 3.0;
pub const LENS_FIELD: f32 = 4.0;
pub const LENS_RAISED: f32 = 5.0;
pub const LENS_PRIMARY: f32 = 6.0;

/// `LiquidMetalParams` presets for [`CHROME`] effect data
/// `[preset, border, flow, element_anchor]`.
pub const CHROME_COOL: f32 = 0.0;
pub const CHROME_GUNMETAL: f32 = 1.0;

fn lens_layer(style: f32, data: [f32; 4]) -> Fx {
    // (frost, veil, dispersion, bevel, depth, magnification, rim, shadow, tint)
    let (frost, veil, dispersion, bevel, depth, magnification, rim, shadow, tint) =
        match style as u32 {
            1 => (0.27, 0.56, 0.032, 10.0, 8.0, 1.012, 1.10, 0.18, 0x10161e),
            2 => (0.22, 0.58, 0.026, 8.0, 7.0, 1.020, 1.35, 0.20, 0x141c26),
            3 => (0.44, 0.74, 0.050, 18.0, 14.0, 1.030, 1.60, 0.32, 0x0d131b),
            4 => (0.16, 0.55, 0.020, 7.0, 5.0, 1.008, 0.90, 0.14, 0x0a1017),
            5 => (0.24, 0.62, 0.030, 9.0, 7.0, 1.012, 1.20, 0.18, 0x131b25),
            6 => (0.24, 0.68, 0.030, 9.0, 7.0, 1.012, 1.45, 0.20, 0x142131),
            _ => (0.34, 0.66, 0.045, 12.0, 10.0, 1.015, 1.35, 0.24, 0x10161e),
        };
    let mul = |v: f32| if v > 0.0 { v } else { 1.0 };
    Fx::lens(LensParams {
        frost: (frost * mul(data[1])).clamp(0.0, 1.0),
        veil: (veil * mul(data[2])).clamp(0.0, 1.0),
        dispersion: (dispersion * mul(data[3])).clamp(0.0, 1.0),
        bevel,
        depth,
        magnification,
        rim,
        shadow,
        tint: rgb(tint),
        light_angle: -2.09,
        ..Default::default()
    })
}

fn chrome_layer(data: [f32; 4]) -> Fx {
    let border = data[1].max(0.0);
    let flow = if data[2] > 0.0 { data[2] } else { 0.3 };
    let mut p = if data[0] as u32 == 1 {
        LiquidMetalParams::gunmetal()
    } else {
        LiquidMetalParams {
            tint: rgb(0xbfcde0),
            light: rgb(0xeff6ff),
            bevel: 5.0,
            dome: 0.42,
            angle: -0.35,
            iridescence: 0.03,
            contrast: 1.1,
            ..LiquidMetalParams::chrome()
        }
    };
    p.flow = (p.flow * flow).clamp(0.0, 1.5);
    p.speed = 0.12;
    if border > 0.0 {
        p.bevel = 3.0;
        p.dome = 0.28;
    }
    if data[3] > 0.5 {
        p = p.anchor(FillAnchor::Element);
    }
    if border > 0.0 {
        Fx::fill(p.border(border))
    } else {
        Fx::fill(p)
    }
}

fn layer(kind: u32, data: [f32; 4], shape: Shape, t: f32, reduced: bool) -> Option<FxLayer> {
    let fx = match kind {
        MESH => {
            let speed = if data[0] > 0.0 { data[0] } else { 0.03 };
            let drift = if data[1] > 0.0 { data[1] } else { 0.08 };
            let p = MeshGradientParams {
                colors: Stops::hex(&[0x060a10, 0x101b27, 0x20364b, 0x0b141e, 0x2a465c, 0x132130]),
                drift,
                speed,
                sharpness: 1.35,
                warp: 0.32,
                ..MeshGradientParams::default()
            };
            return Some(Fx::fill(p).on(shape).at(t).seed(7));
        }
        LENS => lens_layer(data[0], data),
        CHROME => chrome_layer(data),
        FLUTED => {
            let p = FlutedGlassParams {
                rib: if data[0] > 0.0 { data[0] } else { 12.0 },
                refraction: if data[1] > 0.0 { data[1] } else { 9.0 },
                frost: data[2].clamp(0.0, 1.0),
                dispersion: data[3].clamp(0.0, 1.0),
                highlight: 0.45,
                tint: rgb(0x111a25),
                tint_amount: 0.35,
                ..FlutedGlassParams::reeded()
            };
            Fx::fill(p)
        }
        _ => return None,
    };
    Some(fx.on(shape).at(t).reduced(reduced))
}

struct FxCache {
    device_key: DeviceKey,
    format: rune_gpu::TextureFormat,
    fx: FxRenderer,
    compiled_pipelines: usize,
}

#[derive(Default)]
pub struct Gfx {
    fx: Option<FxCache>,
    animating: bool,
}

impl Compositor<State> for Gfx {
    fn animating(&self) -> bool {
        self.animating
    }

    fn release_gpu(&mut self) {
        self.fx = None;
    }

    fn render(&mut self, f: &mut Frame<'_, State>) {
        let (device, queue, size) = (f.device, f.queue, f.size);
        let reduced = f.rt.reduced_motion();
        // Headless snapshots use a fixed, deterministic pose; live windows drift slowly.
        let headless = rune::is_headless();
        self.animating = !reduced && !headless;
        let t = if reduced || headless {
            0.0
        } else {
            f.rt.t as f32
        };

        let mut at: Vec<u32> = Vec::new();
        let mut layers: Vec<FxLayer> = Vec::new();
        let mut placements: Vec<FxSlot> = Vec::new();
        {
            let paint = f.rt.paint_buffers_mut();
            for (n, i) in paint.instances.iter().enumerate() {
                if i.params[1] != KIND_EFFECT {
                    continue;
                }
                let kind = paint.marks.get(n).copied().unwrap_or(0) & 0xff;
                let k = i.params[3];
                let [x, y, w, h] = i.rect.map(|v| v / k);
                let r = i.radii.iter().fold(0.0f32, |a, v| a.max(v.abs())) / k;
                let Some(l) = layer(kind, i.uv, Shape::rounded(x, y, w, h, r), t, reduced) else {
                    continue;
                };
                at.push(n as u32);
                layers.push(l);
                placements.push(FxSlot::default().scale(k).clip(i.clip, i.fade));
            }
        }

        let device_key = f.device_key();
        if self
            .fx
            .as_ref()
            .is_none_or(|c| c.device_key != device_key || c.format != f.format)
        {
            self.fx = None;
            let cache = f.pipeline_cache();
            let fx = FxRenderer::with_pipeline_cache(
                device,
                f.format,
                FxOptions { dither: true },
                cache.as_ref(),
            );
            self.fx = Some(FxCache {
                device_key,
                format: f.format,
                fx,
                compiled_pipelines: 0,
            });
        }
        let cache_entry = self.fx.as_mut().expect("fx cache initialized");
        let fx = &mut cache_entry.fx;
        fx.add_format(device, f.ui.layer_format());
        fx.set_srgb_blend(f.srgb_blend());
        fx.prepare_with_encoder(
            device,
            queue,
            f.encoder,
            &FxFrame {
                viewport: [size.0, size.1],
                scale: 1.0,
                layers: &layers,
                backdrop: None,
                sources: &[],
            },
            &placements,
        );

        let clear = f.rt.clear_color();
        f.prepare_ui();
        f.ui.draw_with_backdrop(
            f.encoder,
            f.target,
            clear,
            &mut |phase, s: &EffectSite<'_>| {
                let Ok(k) = at.binary_search(&s.index) else {
                    return;
                };
                match phase {
                    EffectPhase::Backdrop(enc) => {
                        if let Some(bd) = s.backdrop {
                            fx.blur_backdrop(device, queue, enc, bd, k);
                        }
                    }
                    EffectPhase::Draw(pass) => fx.draw_layer_in(pass, s.format, s.origin, k),
                }
            },
        );
        let compiled = fx.compiled_pipeline_count();
        if compiled != cache_entry.compiled_pipelines {
            cache_entry.compiled_pipelines = compiled;
            f.note_pipeline_compiled();
        }
    }
}
