//! Headless GPU tests for the liquid-glass compositor: every demo scene must render
//! through `Gfx` without uncaptured GPU errors and produce visible, non-black frames.

use std::sync::{Arc, Mutex};

use rune::compose::{Compositor, Frame};
use rune::render::{Gpu, OFFSCREEN_FORMAT, Offscreen, Renderer};
use rune::{Env, Runtime};
use sentinel_ui::gfx::Gfx;
use sentinel_ui::state::{LaunchConfig, State};
use sentinel_ui::view::{SCENES, view};

fn render_scene(scene: fn(&mut State), size: (u32, u32)) -> Option<Vec<u8>> {
    let mut state = State::new(LaunchConfig::default());
    scene(&mut state);
    let mut rt = Runtime::new(
        state,
        view,
        (size.0 as f32, size.1 as f32),
        Env::new(true, 1.0),
    );
    rt.track_marks = true;

    let gpu = Gpu::test_headless()?;
    let errors: Arc<Mutex<Vec<String>>> = Arc::default();
    {
        let errors = errors.clone();
        gpu.device
            .on_uncaptured_error(Arc::new(move |e: rune_gpu::Error| {
                errors.lock().unwrap().push(e.to_string());
            }));
    }
    let mut ui = Renderer::new(&gpu.device, OFFSCREEN_FORMAT);
    ui.attach_text(&mut rt.text.atlas);
    let off = Offscreen::new(&gpu.device, size.0, size.1);
    let mut gfx = Gfx::default();

    rt.frame(0.0);
    let mut encoder = gpu.device.create_command_encoder(&Default::default());
    {
        let mut frame = Frame {
            device: &gpu.device,
            queue: &gpu.queue,
            encoder: &mut encoder,
            target: &off.view,
            format: OFFSCREEN_FORMAT,
            size,
            dt: 0.0,
            update_ms: 0.0,
            rt: &mut rt,
            ui: &mut ui,
        };
        gfx.render(&mut frame);
    }
    off.copy(&mut encoder);
    ui.submit(&gpu.queue, encoder);
    gpu.device
        .poll(rune_gpu::PollType::wait_indefinitely())
        .ok();

    let errors = errors.lock().unwrap();
    assert!(
        errors.is_empty(),
        "uncaptured GPU errors while rendering scene: {errors:?}"
    );
    assert!(!gpu.is_lost(), "GPU device was lost while rendering");
    Some(off.read(&gpu.device))
}

#[test]
fn every_scene_renders_visible_pixels_through_the_liquid_glass_compositor() {
    let size = (640, 400);
    for (name, scene) in SCENES {
        let Some(pixels) = render_scene(*scene, size) else {
            return;
        };
        assert_eq!(
            pixels.len(),
            (size.0 * size.1 * 4) as usize,
            "scene {name} returned an unexpected readback size"
        );
        let mut min = 255u8;
        let mut max = 0u8;
        let mut bright = 0usize;
        let mut sum = 0u64;
        for px in pixels.as_chunks::<4>().0 {
            let luma = ((u16::from(px[0]) + u16::from(px[1]) + u16::from(px[2])) / 3) as u8;
            min = min.min(luma);
            max = max.max(luma);
            sum += u64::from(luma);
            if luma > 110 {
                bright += 1;
            }
        }
        let mean = sum / (pixels.len() / 4) as u64;
        assert!(
            max > 180,
            "scene {name} looks black (max luma {max}, mean {mean})"
        );
        assert!(
            min < 80 && mean > 8,
            "scene {name} lacks contrast (min luma {min}, mean {mean})"
        );
        assert!(
            bright > 80,
            "scene {name} has too few readable bright pixels ({bright})"
        );
    }
}
