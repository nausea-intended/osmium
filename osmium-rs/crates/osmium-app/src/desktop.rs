//! Optional native desktop window (`winit` 0.30 + `softbuffer` 0.4) and speaker output (`cpal` 0.15) host.
//!
//! - `--features desktop-shell` → Opens a real OS window with softbuffer RGBA->ARGB blitting, F11 fullscreen, and scroll
//! - `--features audio-out`     → Streams decoded interleaved `f32` PCM samples to speakers

#[cfg(feature = "desktop-shell")]
use crate::media_pump::SharedRgbaFrame;

/// Returns active desktop/audio host features compiled into this binary.
pub fn compiled_host_features() -> Vec<&'static str> {
    #[allow(unused_mut)]
    let mut features = Vec::new();
    #[cfg(feature = "desktop-shell")]
    features.push("winit-softbuffer-window");
    #[cfg(feature = "audio-out")]
    features.push("cpal-audio");
    features
}

/// Real speaker output stream backed by `cpal` (`--features audio-out`).
#[cfg(feature = "audio-out")]
pub struct AudioOutputSink {
    _stream: cpal::Stream,
    pub sample_rate: u32,
    pub channels: u16,
}

#[cfg(feature = "audio-out")]
impl AudioOutputSink {
    pub fn open(
        pcm_queue: std::sync::Arc<std::sync::Mutex<std::collections::VecDeque<f32>>>,
    ) -> Result<Self, String> {
        use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
        let host = cpal::default_host();
        let device = host
            .default_output_device()
            .ok_or_else(|| "no default audio output device found".to_string())?;
        let supported = device
            .default_output_config()
            .map_err(|e| format!("default output config failed: {}", e))?;
        let config: cpal::StreamConfig = supported.clone().into();
        let sample_rate = config.sample_rate.0;
        let channels = config.channels;

        let stream = match supported.sample_format() {
            cpal::SampleFormat::F32 => device
                .build_output_stream(
                    &config,
                    move |out: &mut [f32], _: &cpal::OutputCallbackInfo| {
                        let Ok(mut q) = pcm_queue.lock() else {
                            out.fill(0.0);
                            return;
                        };
                        for sample in out.iter_mut() {
                            *sample = q.pop_front().unwrap_or(0.0);
                        }
                    },
                    |err| eprintln!("osmium audio stream error: {}", err),
                    None,
                )
                .map_err(|e| format!("failed to build f32 output stream: {}", e))?,
            other => {
                return Err(format!("unsupported sample format {:?} (expected F32)", other));
            }
        };
        stream.play().map_err(|e| format!("failed to start audio stream: {}", e))?;
        Ok(Self { _stream: stream, sample_rate, channels })
    }
}

/// Interactive callbacks connecting OS window events back to OsmiumRuntime & Spark V8.
#[cfg(feature = "desktop-shell")]
#[derive(Default)]
pub struct DesktopCallbacks {
    pub on_scroll: Option<Box<dyn FnMut(i32)>>,
    pub on_click: Option<Box<dyn FnMut(i32, i32, u8)>>,
    pub on_key: Option<Box<dyn FnMut(&str)>>,
    pub on_resize: Option<Box<dyn FnMut(u32, u32)>>,
    pub on_tick: Option<Box<dyn FnMut()>>,
}

/// Opens a native `winit` desktop window and blits decoded `MediaPump` RGBA frames (`--features desktop-shell`).
#[cfg(feature = "desktop-shell")]
#[allow(dead_code)]
pub fn run_desktop_window(
    title: &str,
    width: u32,
    height: u32,
    frame_sink: Option<SharedRgbaFrame>,
) -> Result<(), String> {
    run_desktop_window_interactive(title, width, height, frame_sink, DesktopCallbacks::default())
}

/// Interactive `winit` desktop window supporting wheel + keyboard scroll callbacks (`--features desktop-shell`).
#[cfg(feature = "desktop-shell")]
#[allow(dead_code)]
pub fn run_desktop_window_with_scroll(
    title: &str,
    width: u32,
    height: u32,
    frame_sink: Option<SharedRgbaFrame>,
    on_scroll: Option<Box<dyn FnMut(i32)>>,
) -> Result<(), String> {
    run_desktop_window_interactive(
        title,
        width,
        height,
        frame_sink,
        DesktopCallbacks { on_scroll, ..Default::default() },
    )
}

/// Full interactive `winit` desktop browser window with mouse click hit-testing,
/// keyboard dispatch, resize sync, and 60fps continuous event/video tick pumping (`--features desktop-shell`).
#[cfg(feature = "desktop-shell")]
pub fn run_desktop_window_interactive(
    title: &str,
    width: u32,
    height: u32,
    frame_sink: Option<SharedRgbaFrame>,
    callbacks: DesktopCallbacks,
) -> Result<(), String> {
    use std::num::NonZeroU32;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use osmium_prism::yuv::{rgba_to_argb_u32, scale_rgba_bilinear};
    use winit::application::ApplicationHandler;
    use winit::dpi::LogicalSize;
    use winit::event::{ElementState, MouseButton, MouseScrollDelta, WindowEvent};
    use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
    use winit::keyboard::{Key, NamedKey};
    use winit::window::{Fullscreen, Window, WindowId};

    struct OsmiumWindowApp {
        title: String,
        width: u32,
        height: u32,
        fullscreen: bool,
        scroll_y: f32,
        cursor_x: i32,
        cursor_y: i32,
        frame_sink: Option<SharedRgbaFrame>,
        callbacks: DesktopCallbacks,
        window: Option<Arc<Window>>,
        _context: Option<softbuffer::Context<Arc<Window>>>,
        surface: Option<softbuffer::Surface<Arc<Window>, Arc<Window>>>,
    }

    impl OsmiumWindowApp {
        fn apply_scroll_delta(&mut self, delta_px: i32) {
            self.scroll_y = (self.scroll_y + delta_px as f32).max(0.0);
            if let Some(cb) = self.callbacks.on_scroll.as_mut() {
                cb(delta_px);
            }
            if let Some(win) = &self.window {
                win.request_redraw();
            }
        }
    }

    impl ApplicationHandler for OsmiumWindowApp {
        fn resumed(&mut self, event_loop: &ActiveEventLoop) {
            let attrs = Window::default_attributes()
                .with_title(self.title.clone())
                .with_inner_size(LogicalSize::new(self.width as f64, self.height as f64));
            if let Ok(win) = event_loop.create_window(attrs) {
                let win = Arc::new(win);
                if let Ok(ctx) = softbuffer::Context::new(win.clone()) {
                    if let Ok(surf) = softbuffer::Surface::new(&ctx, win.clone()) {
                        self.surface = Some(surf);
                        self._context = Some(ctx);
                    }
                }
                win.request_redraw();
                self.window = Some(win);
            }
        }

        fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
            if let Some(on_tick) = self.callbacks.on_tick.as_mut() {
                on_tick();
                if let Some(win) = &self.window {
                    win.request_redraw();
                }
                event_loop.set_control_flow(ControlFlow::WaitUntil(
                    Instant::now() + Duration::from_millis(16),
                ));
            }
        }

        fn window_event(
            &mut self,
            event_loop: &ActiveEventLoop,
            _id: WindowId,
            event: WindowEvent,
        ) {
            match event {
                WindowEvent::CloseRequested => event_loop.exit(),
                WindowEvent::Resized(size) => {
                    self.width = size.width;
                    self.height = size.height;
                    if let (Some(nw), Some(nh), Some(surf)) = (
                        NonZeroU32::new(size.width),
                        NonZeroU32::new(size.height),
                        &mut self.surface,
                    ) {
                        let _ = surf.resize(nw, nh);
                    }
                    if let Some(cb) = self.callbacks.on_resize.as_mut() {
                        cb(size.width, size.height);
                    }
                    if let Some(win) = &self.window {
                        win.request_redraw();
                    }
                }
                WindowEvent::CursorMoved { position, .. } => {
                    self.cursor_x = position.x.round() as i32;
                    self.cursor_y = position.y.round() as i32;
                }
                WindowEvent::MouseInput { state: ElementState::Released, button, .. } => {
                    let btn_code = match button {
                        MouseButton::Left => 0,
                        MouseButton::Middle => 1,
                        MouseButton::Right => 2,
                        _ => 0,
                    };
                    if let Some(cb) = self.callbacks.on_click.as_mut() {
                        cb(self.cursor_x, self.cursor_y, btn_code);
                    }
                    if let Some(win) = &self.window {
                        win.request_redraw();
                    }
                }
                WindowEvent::MouseWheel { delta, .. } => {
                    let dy = match delta {
                        MouseScrollDelta::LineDelta(_, y) => (-y * 48.0).round() as i32,
                        MouseScrollDelta::PixelDelta(pos) => (-pos.y).round() as i32,
                    };
                    self.apply_scroll_delta(dy);
                }
                WindowEvent::KeyboardInput { event, .. } if event.state == ElementState::Pressed => {
                    match &event.logical_key {
                        Key::Named(NamedKey::F11) => {
                            self.fullscreen = !self.fullscreen;
                            if let Some(win) = &self.window {
                                win.set_fullscreen(if self.fullscreen {
                                    Some(Fullscreen::Borderless(None))
                                } else {
                                    None
                                });
                            }
                        }
                        Key::Named(NamedKey::Escape) if self.fullscreen => {
                            self.fullscreen = false;
                            if let Some(win) = &self.window {
                                win.set_fullscreen(None);
                            }
                        }
                        Key::Named(NamedKey::PageDown) => {
                            self.apply_scroll_delta((self.height as i32 / 2).max(240));
                        }
                        Key::Named(NamedKey::Space) => {
                            if let Some(cb) = self.callbacks.on_key.as_mut() {
                                cb("Space");
                            } else {
                                self.apply_scroll_delta((self.height as i32 / 2).max(240));
                            }
                        }
                        Key::Named(NamedKey::PageUp) => {
                            self.apply_scroll_delta(-((self.height as i32 / 2).max(240)));
                        }
                        Key::Named(NamedKey::ArrowDown) => self.apply_scroll_delta(48),
                        Key::Named(NamedKey::ArrowUp) => self.apply_scroll_delta(-48),
                        Key::Named(NamedKey::ArrowLeft) => {
                            if let Some(cb) = self.callbacks.on_key.as_mut() {
                                cb("ArrowLeft");
                            }
                        }
                        Key::Named(NamedKey::ArrowRight) => {
                            if let Some(cb) = self.callbacks.on_key.as_mut() {
                                cb("ArrowRight");
                            }
                        }
                        Key::Named(NamedKey::Home) => self.apply_scroll_delta(-(self.scroll_y as i32)),
                        Key::Named(NamedKey::F5) => {
                            if let Some(cb) = self.callbacks.on_key.as_mut() {
                                cb("F5");
                            }
                        }
                        Key::Named(NamedKey::BrowserBack) => {
                            if let Some(cb) = self.callbacks.on_key.as_mut() {
                                cb("BrowserBack");
                            }
                        }
                        Key::Named(NamedKey::BrowserForward) => {
                            if let Some(cb) = self.callbacks.on_key.as_mut() {
                                cb("BrowserForward");
                            }
                        }
                        Key::Named(NamedKey::Enter) => {
                            if let Some(cb) = self.callbacks.on_key.as_mut() {
                                cb("Enter");
                            }
                        }
                        Key::Named(NamedKey::Backspace) => {
                            if let Some(cb) = self.callbacks.on_key.as_mut() {
                                cb("Backspace");
                            }
                        }
                        Key::Character(txt) if txt.as_str().eq_ignore_ascii_case("f") => {
                            self.fullscreen = !self.fullscreen;
                            if let Some(win) = &self.window {
                                win.set_fullscreen(if self.fullscreen {
                                    Some(Fullscreen::Borderless(None))
                                } else {
                                    None
                                });
                            }
                        }
                        Key::Character(txt) => {
                            if let Some(cb) = self.callbacks.on_key.as_mut() {
                                cb(txt.as_str());
                            }
                        }
                        _ => {}
                    }
                }
                WindowEvent::RedrawRequested => {
                    if let (Some(win), Some(surf)) = (&self.window, &mut self.surface) {
                        let sz = win.inner_size();
                        if let (Some(nw), Some(nh)) = (NonZeroU32::new(sz.width), NonZeroU32::new(sz.height)) {
                            let _ = surf.resize(nw, nh);
                            if let Ok(mut buf) = surf.buffer_mut() {
                                let w = sz.width as usize;
                                let h = sz.height as usize;
                                let frame_opt = self
                                    .frame_sink
                                    .as_ref()
                                    .and_then(|s| s.lock().ok().and_then(|g| g.clone()));
                                if let Some((fw, fh, rgba)) = frame_opt {
                                    let scaled = scale_rgba_bilinear(&rgba, fw as usize, fh as usize, w, h);
                                    let argb = rgba_to_argb_u32(&scaled);
                                    let count = buf.len().min(argb.len());
                                    buf[..count].copy_from_slice(&argb[..count]);
                                } else {
                                    buf.fill(0x000B_0E14);
                                }
                                let _ = buf.present();
                            }
                        }
                        win.pre_present_notify();
                    }
                }
                _ => {}
            }
        }
    }

    let event_loop = EventLoop::new().map_err(|e| format!("event loop init: {}", e))?;
    let mut app = OsmiumWindowApp {
        title: title.to_string(),
        width,
        height,
        fullscreen: false,
        scroll_y: 0.0,
        cursor_x: 0,
        cursor_y: 0,
        frame_sink,
        callbacks,
        window: None,
        _context: None,
        surface: None,
    };
    event_loop.run_app(&mut app).map_err(|e| format!("event loop exit: {}", e))
}
