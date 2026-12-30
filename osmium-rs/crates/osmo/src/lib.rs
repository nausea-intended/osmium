#![cfg_attr(not(feature = "std"), no_std)]

//! `osmo` — Universal Osmium OS Abstraction Layer (`no_std` + C ABI vtable).
//!
//! Any operating system — Linux, Windows, macOS, BSD, UEFI, Redox, or a brand-new OS built
//! from scratch — can run the Osmium Browser Engine by implementing either:
//! 1. The Rust [`OsPlatform`] trait (works in `#![no_std]` + `alloc` with zero third-party deps), or
//! 2. The `#[repr(C)]` [`OsmiumHostVTable`] struct of plain C function pointers for kernels
//!    written in C, C++, Zig, or Assembly.

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::ffi::{c_char, c_void, CStr};

/// Hardware and kernel capabilities reported by the host OS driver.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OsCapabilities {
    pub no_std_compatible: bool,
    pub has_framebuffer: bool,
    pub has_monotonic_clock: bool,
    pub has_wall_clock: bool,
    pub has_tcp_sockets: bool,
    pub has_audio_dac: bool,
    pub has_filesystem: bool,
}

impl OsCapabilities {
    /// Absolute minimum profile for a freestanding kernel: software rendering only.
    pub const fn bare_metal_minimal() -> Self {
        Self {
            no_std_compatible: true,
            has_framebuffer: true,
            has_monotonic_clock: false,
            has_wall_clock: false,
            has_tcp_sockets: false,
            has_audio_dac: false,
            has_filesystem: false,
        }
    }

    pub const fn desktop_full() -> Self {
        Self {
            no_std_compatible: true,
            has_framebuffer: true,
            has_monotonic_clock: true,
            has_wall_clock: true,
            has_tcp_sockets: true,
            has_audio_dac: true,
            has_filesystem: true,
        }
    }
}

/// Outbound HTTP/HTTPS request issued by Osmium to the host OS networking stack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PalHttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

/// Inbound HTTP/HTTPS response returned by the host OS networking stack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PalHttpResponse {
    pub final_url: String,
    pub status: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Transport error returned by an OS PAL driver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PalNetError {
    OfflineKernel,
    TransportFailed(String),
}

/// Universal OS input event emitted by host kernels (PS/2, USB HID, touch, Wayland/Winit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PalInputEvent {
    PointerMove { x: i32, y: i32 },
    PointerDown { x: i32, y: i32, button: u8 },
    PointerUp { x: i32, y: i32, button: u8 },
    Scroll { delta_y: i32 },
    KeyChar { ch: char },
    KeyCode { code: u32, modifiers: u8, pressed: bool },
}

/// Universal OS contract implemented once per target operating system or scratch kernel.
pub trait OsPlatform: Send {
    /// Human-readable OS identifier (e.g. `"ScratchOS 0.1"`, `"UEFI GOP"`, `"Linux"`).
    fn os_name(&self) -> &str;

    /// Declare which hardware/kernel subsystems this OS exposes.
    fn capabilities(&self) -> OsCapabilities {
        OsCapabilities::bare_metal_minimal()
    }

    /// Monotonic microsecond timestamp (PIT/HPET/TSC/OS timer). Returns `0` if unavailable.
    fn monotonic_us(&self) -> u64 {
        0
    }

    /// Monotonic millisecond helper derived from `monotonic_us` for coarse frame/ABR timers.
    fn monotonic_ms(&self) -> u64 {
        self.monotonic_us() / 1_000
    }

    /// Unix wall-clock seconds since 1970-01-01 (RTC/CMOS). Returns `0` if unavailable.
    fn unix_time_sec(&self) -> u64 {
        0
    }

    /// Blit rendered ARGB8888 pixels directly to the host OS linear framebuffer or compositor.
    fn present_framebuffer(&mut self, _argb_pixels: &[u32], _width: u32, _height: u32) {}

    /// Present only a dirty bounding rectangle to the host OS compositor; defaults to full frame.
    #[allow(clippy::too_many_arguments)]
    fn present_dirty_framebuffer(
        &mut self,
        argb_pixels: &[u32],
        width: u32,
        height: u32,
        _dirty_x: u32,
        _dirty_y: u32,
        _dirty_w: u32,
        _dirty_h: u32,
    ) {
        self.present_framebuffer(argb_pixels, width, height);
    }

    /// Push interleaved `f32` PCM samples to the OS audio DAC / DMA ring buffer.
    fn push_audio_pcm(&mut self, _interleaved_f32: &[f32], _sample_rate: u32, _channels: u16) {}

    /// Poll the next queued OS keyboard/pointer/scroll event, if any.
    fn poll_input(&mut self) -> Option<PalInputEvent> {
        None
    }

    /// Read UTF-8 text from the host OS clipboard (if supported).
    fn clipboard_get(&self) -> Option<String> {
        None
    }

    /// Write UTF-8 text to the host OS clipboard (if supported).
    fn clipboard_set(&mut self, _text: &str) {}

    /// Execute a network request via the host OS socket/TLS stack (optional for offline OSes).
    fn http_fetch(&mut self, _req: &PalHttpRequest) -> Result<PalHttpResponse, PalNetError> {
        Err(PalNetError::OfflineKernel)
    }

    /// Emit diagnostic text to kernel serial console (COM1/UART) or syslog.
    fn log(&self, _level: u8, _message: &str) {}

    /// Power-saving CPU pause hint for bare-metal idle spin loops (`HLT`/`WFI`/`pause`).
    fn cpu_hint_pause(&self) {
        core::hint::spin_loop();
    }

    /// Optional kernel-enforced RAM ceiling in bytes (`0` = unbounded host memory).
    fn memory_budget_bytes(&self) -> usize {
        0
    }

    /// Declare host framebuffer pixel packing (`0=ARGB8888`, `1=RGBA8888`, `2=BGRA8888`, `3=Bgr888`, `4=Rgb565`).
    fn framebuffer_preferred_format(&self) -> u32 {
        0
    }

    /// Cooperative thread/fiber yield hook for multi-tab bare-metal event loops.
    fn yield_thread(&self) {
        self.cpu_hint_pause();
    }

    /// Report host OS appearance preference (`false` = light default, `true` = dark).
    fn prefers_dark_mode(&self) -> bool {
        false
    }

    /// Report host power condition so browsers can throttle background tabs on low battery.
    fn power_state(&self) -> HostPowerState {
        HostPowerState::Unknown
    }

    /// Report host thermal headroom so browsers can shed compositing cost under heat pressure.
    fn thermal_state(&self) -> HostThermalState {
        HostThermalState::Nominal
    }

    /// Report coarse network connectivity type for offline/metered prefetch gating.
    fn network_type(&self) -> HostNetworkType {
        HostNetworkType::Unknown
    }

    /// Report host HiDPI display scale factor in milli-units (e.g. `1000` = 1.0x, `2000` = 2.0x, Osmo v3.3).
    fn display_scale_milli(&self) -> u32 {
        1000
    }

    /// Report whether the host exposes a system clipboard so UI can gate copy/paste actions (Osmo v3.4).
    fn supports_clipboard(&self) -> bool {
        false
    }

    /// Report whether the host exposes touch/multi-touch input hardware (Osmo v3.5).
    fn supports_touch(&self) -> bool {
        false
    }
}

/// Coarse host power state exposed by `osmo` v3.0 without requiring OS-specific syscalls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostPowerState {
    Unknown,
    AcLine,
    BatteryNormal,
    BatteryLow,
}

/// Coarse host thermal condition exposed by `osmo` v3.1 for adaptive frame pacing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostThermalState {
    Nominal,
    Fair,
    Serious,
    Critical,
}

/// Coarse host network connectivity exposed by `osmo` v3.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostNetworkType {
    Unknown,
    Offline,
    Ethernet,
    Wifi,
    Cellular,
}

/// Freestanding in-memory OS driver requiring zero OS syscalls (ideal for bring-up & unit tests).
#[derive(Clone, Debug)]
pub struct ScratchOsPlatform {
    pub name: String,
    pub clock_us: u64,
    pub wall_sec: u64,
    pub last_frame_w: u32,
    pub last_frame_h: u32,
    pub presented_frames: u64,
    pub last_pixel_sample: u32,
    pub input_queue: Vec<PalInputEvent>,
    pub clipboard_text: Option<String>,
    pub ram_budget_bytes: usize,
    pub preferred_pixel_format: u32,
    pub preferred_dark_mode: bool,
    pub host_power_state: HostPowerState,
    pub host_thermal_state: HostThermalState,
    pub host_network_type: HostNetworkType,
    pub host_display_scale_milli: u32,
    pub host_supports_touch: bool,
}

impl ScratchOsPlatform {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            clock_us: 0,
            wall_sec: 1_735_430_400,
            last_frame_w: 0,
            last_frame_h: 0,
            presented_frames: 0,
            last_pixel_sample: 0,
            input_queue: Vec::new(),
            clipboard_text: None,
            ram_budget_bytes: 0,
            preferred_pixel_format: 0,
            preferred_dark_mode: false,
            host_power_state: HostPowerState::Unknown,
            host_thermal_state: HostThermalState::Nominal,
            host_network_type: HostNetworkType::Unknown,
            host_display_scale_milli: 1000,
            host_supports_touch: false,
        }
    }

    pub fn with_memory_budget(mut self, bytes: usize) -> Self {
        self.ram_budget_bytes = bytes;
        self
    }

    pub fn with_pixel_format(mut self, fmt: u32) -> Self {
        self.preferred_pixel_format = fmt;
        self
    }

    pub fn with_dark_mode(mut self, dark: bool) -> Self {
        self.preferred_dark_mode = dark;
        self
    }

    pub fn with_power_state(mut self, state: HostPowerState) -> Self {
        self.host_power_state = state;
        self
    }

    pub fn with_thermal_state(mut self, state: HostThermalState) -> Self {
        self.host_thermal_state = state;
        self
    }

    pub fn with_network_type(mut self, net: HostNetworkType) -> Self {
        self.host_network_type = net;
        self
    }

    pub fn with_display_scale_milli(mut self, scale_milli: u32) -> Self {
        self.host_display_scale_milli = scale_milli.max(250);
        self
    }

    pub fn with_touch_support(mut self, supported: bool) -> Self {
        self.host_supports_touch = supported;
        self
    }

    pub fn advance_ticks_us(&mut self, delta_us: u64) {
        self.clock_us = self.clock_us.saturating_add(delta_us);
    }

    pub fn push_input(&mut self, ev: PalInputEvent) {
        self.input_queue.push(ev);
    }
}

impl Default for ScratchOsPlatform {
    fn default() -> Self {
        Self::new("ScratchOS-Freestanding")
    }
}

impl OsPlatform for ScratchOsPlatform {
    fn os_name(&self) -> &str {
        &self.name
    }

    fn capabilities(&self) -> OsCapabilities {
        OsCapabilities {
            has_monotonic_clock: true,
            has_wall_clock: true,
            ..OsCapabilities::bare_metal_minimal()
        }
    }

    fn monotonic_us(&self) -> u64 {
        self.clock_us
    }

    fn unix_time_sec(&self) -> u64 {
        self.wall_sec
    }

    fn present_framebuffer(&mut self, argb_pixels: &[u32], width: u32, height: u32) {
        self.last_frame_w = width;
        self.last_frame_h = height;
        self.presented_frames = self.presented_frames.saturating_add(1);
        if let Some(&first) = argb_pixels.first() {
            self.last_pixel_sample = first;
        }
    }

    fn poll_input(&mut self) -> Option<PalInputEvent> {
        if self.input_queue.is_empty() {
            None
        } else {
            Some(self.input_queue.remove(0))
        }
    }

    fn clipboard_get(&self) -> Option<String> {
        self.clipboard_text.clone()
    }

    fn clipboard_set(&mut self, text: &str) {
        self.clipboard_text = Some(text.to_string());
    }

    fn memory_budget_bytes(&self) -> usize {
        self.ram_budget_bytes
    }

    fn framebuffer_preferred_format(&self) -> u32 {
        self.preferred_pixel_format
    }

    fn prefers_dark_mode(&self) -> bool {
        self.preferred_dark_mode
    }

    fn power_state(&self) -> HostPowerState {
        self.host_power_state
    }

    fn thermal_state(&self) -> HostThermalState {
        self.host_thermal_state
    }

    fn network_type(&self) -> HostNetworkType {
        self.host_network_type
    }

    fn display_scale_milli(&self) -> u32 {
        self.host_display_scale_milli
    }

    fn supports_clipboard(&self) -> bool {
        true
    }

    fn supports_touch(&self) -> bool {
        self.host_supports_touch
    }
}

/// Standard OS clock/stdio driver available whenever Rust `std` is present.
#[cfg(feature = "std")]
#[derive(Debug)]
pub struct StdHostPlatform {
    start: std::time::Instant,
    label: String,
}

#[cfg(feature = "std")]
impl StdHostPlatform {
    pub fn current() -> Self {
        Self {
            start: std::time::Instant::now(),
            label: alloc::format!("std-{}", std::env::consts::OS),
        }
    }
}

#[cfg(feature = "std")]
impl Default for StdHostPlatform {
    fn default() -> Self {
        Self::current()
    }
}

#[cfg(feature = "std")]
impl OsPlatform for StdHostPlatform {
    fn os_name(&self) -> &str {
        &self.label
    }

    fn capabilities(&self) -> OsCapabilities {
        OsCapabilities {
            has_framebuffer: true,
            has_monotonic_clock: true,
            has_wall_clock: true,
            has_tcp_sockets: false,
            has_audio_dac: false,
            has_filesystem: true,
            no_std_compatible: true,
        }
    }

    fn monotonic_us(&self) -> u64 {
        self.start.elapsed().as_micros() as u64
    }

    fn unix_time_sec(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// Pick the best default OS platform driver for the current compilation target.
pub fn default_platform() -> Box<dyn OsPlatform> {
    #[cfg(feature = "std")]
    {
        Box::new(StdHostPlatform::current())
    }
    #[cfg(not(feature = "std"))]
    {
        Box::new(ScratchOsPlatform::default())
    }
}

/// C-ABI host driver vtable filled out by any non-Rust OS kernel (C, C++, Zig, Assembly).
/// Every callback pointer is nullable except `ctx` (which may also be null if stateless).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct OsmiumHostVTable {
    pub abi_version: u32,
    pub ctx: *mut c_void,
    pub os_name: *const c_char,
    pub monotonic_us: Option<unsafe extern "C" fn(ctx: *mut c_void) -> u64>,
    pub unix_time_sec: Option<unsafe extern "C" fn(ctx: *mut c_void) -> u64>,
    pub present_argb: Option<unsafe extern "C" fn(ctx: *mut c_void, argb: *const u32, width: u32, height: u32)>,
    pub push_audio_pcm: Option<unsafe extern "C" fn(ctx: *mut c_void, samples: *const f32, count: usize, sample_rate: u32, channels: u16)>,
    /// Optional C HTTP callback: writes response body into `out_body` up to `out_cap`, sets `*out_len` and HTTP status, returns `>= 0` status or `< 0` error.
    pub http_get: Option<unsafe extern "C" fn(ctx: *mut c_void, url: *const c_char, out_body: *mut u8, out_cap: usize, out_len: *mut usize) -> i32>,
    pub log: Option<unsafe extern "C" fn(ctx: *mut c_void, level: u8, message: *const c_char)>,
}

// SAFETY: Host OS embedders guarantee thread-compatibility when sending handles across threads.
unsafe impl Send for OsmiumHostVTable {}

/// Adapter wrapping a C [`OsmiumHostVTable`] into a safe Rust [`OsPlatform`] implementation.
pub struct VTablePlatform {
    table: OsmiumHostVTable,
    cached_name: String,
}

impl VTablePlatform {
    pub fn from_vtable(table: OsmiumHostVTable) -> Self {
        let cached_name = if table.os_name.is_null() {
            "CustomC-OS".to_string()
        } else {
            // SAFETY: embedder passed a valid NUL-terminated UTF-8 string or null.
            unsafe { CStr::from_ptr(table.os_name) }
                .to_str()
                .unwrap_or("CustomC-OS")
                .to_string()
        };
        Self { table, cached_name }
    }
}

impl OsPlatform for VTablePlatform {
    fn os_name(&self) -> &str {
        &self.cached_name
    }

    fn capabilities(&self) -> OsCapabilities {
        OsCapabilities {
            no_std_compatible: true,
            has_framebuffer: self.table.present_argb.is_some(),
            has_monotonic_clock: self.table.monotonic_us.is_some(),
            has_wall_clock: self.table.unix_time_sec.is_some(),
            has_tcp_sockets: self.table.http_get.is_some(),
            has_audio_dac: self.table.push_audio_pcm.is_some(),
            has_filesystem: false,
        }
    }

    fn monotonic_us(&self) -> u64 {
        match self.table.monotonic_us {
            Some(f) => unsafe { f(self.table.ctx) },
            None => 0,
        }
    }

    fn unix_time_sec(&self) -> u64 {
        match self.table.unix_time_sec {
            Some(f) => unsafe { f(self.table.ctx) },
            None => 0,
        }
    }

    fn present_framebuffer(&mut self, argb_pixels: &[u32], width: u32, height: u32) {
        if let Some(f) = self.table.present_argb {
            unsafe { f(self.table.ctx, argb_pixels.as_ptr(), width, height) };
        }
    }

    fn push_audio_pcm(&mut self, interleaved_f32: &[f32], sample_rate: u32, channels: u16) {
        if let Some(f) = self.table.push_audio_pcm {
            unsafe {
                f(
                    self.table.ctx,
                    interleaved_f32.as_ptr(),
                    interleaved_f32.len(),
                    sample_rate,
                    channels,
                )
            };
        }
    }

    fn http_fetch(&mut self, req: &PalHttpRequest) -> Result<PalHttpResponse, PalNetError> {
        let Some(fetch_fn) = self.table.http_get else {
            return Err(PalNetError::OfflineKernel);
        };
        let mut c_url = Vec::with_capacity(req.url.len() + 1);
        c_url.extend_from_slice(req.url.as_bytes());
        c_url.push(0);
        let mut buf = alloc::vec![0u8; 512 * 1024];
        let mut out_len = 0usize;
        let status = unsafe {
            fetch_fn(
                self.table.ctx,
                c_url.as_ptr() as *const c_char,
                buf.as_mut_ptr(),
                buf.len(),
                &mut out_len,
            )
        };
        if status < 0 {
            return Err(PalNetError::TransportFailed("C host http_get failed".to_string()));
        }
        buf.truncate(out_len.min(buf.len()));
        Ok(PalHttpResponse {
            final_url: req.url.clone(),
            status: status as u16,
            reason: "OK".to_string(),
            headers: Vec::new(),
            body: buf,
        })
    }

    fn log(&self, level: u8, message: &str) {
        if let Some(f) = self.table.log {
            let mut msg = Vec::with_capacity(message.len() + 1);
            msg.extend_from_slice(message.as_bytes());
            msg.push(0);
            unsafe { f(self.table.ctx, level, msg.as_ptr() as *const c_char) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scratch_os_and_c_vtable_drivers_work() {
        let mut scratch = ScratchOsPlatform::new("MyScratchKernel-0.1");
        scratch.advance_ticks_us(16_667);
        assert_eq!(scratch.monotonic_us(), 16_667);
        scratch.present_framebuffer(&[0xFF11_2233, 0xFF44_5566], 2, 1);
        assert_eq!(scratch.presented_frames, 1);
        assert_eq!(scratch.last_pixel_sample, 0xFF11_2233);
        assert!(scratch.http_fetch(&PalHttpRequest {
            method: "GET".into(),
            url: "https://example.org".into(),
            headers: Vec::new(),
            body: None,
        }).is_err());

        unsafe extern "C" fn mock_clock(_ctx: *mut c_void) -> u64 {
            42_000
        }
        let c_table = OsmiumHostVTable {
            abi_version: 4,
            ctx: core::ptr::null_mut(),
            os_name: b"ZigScratchOS\0".as_ptr() as *const c_char,
            monotonic_us: Some(mock_clock),
            unix_time_sec: None,
            present_argb: None,
            push_audio_pcm: None,
            http_get: None,
            log: None,
        };
        let wrapped = VTablePlatform::from_vtable(c_table);
        assert_eq!(wrapped.os_name(), "ZigScratchOS");
        assert_eq!(wrapped.monotonic_us(), 42_000);
        assert!(wrapped.capabilities().has_monotonic_clock);
        assert!(!wrapped.capabilities().has_tcp_sockets);

        scratch.push_input(PalInputEvent::PointerDown { x: 24, y: 12, button: 1 });
        scratch.push_input(PalInputEvent::KeyCode { code: 0x0D, modifiers: 0b0001, pressed: true });
        scratch.clipboard_set("osmium-v28");
        assert_eq!(scratch.monotonic_ms(), 16);
        assert_eq!(scratch.poll_input(), Some(PalInputEvent::PointerDown { x: 24, y: 12, button: 1 }));
        assert_eq!(scratch.poll_input(), Some(PalInputEvent::KeyCode { code: 0x0D, modifiers: 0b0001, pressed: true }));
        assert_eq!(scratch.poll_input(), None);
        scratch.present_dirty_framebuffer(&[0xFFAA_BBCC, 0xFF00_0000], 2, 1, 0, 0, 1, 1);
        assert_eq!(scratch.presented_frames, 2);
        assert_eq!(scratch.clipboard_get().as_deref(), Some("osmium-v28"));
        scratch.cpu_hint_pause();
        scratch.yield_thread();
        let budgeted = ScratchOsPlatform::new("TightRAM")
            .with_memory_budget(16 * 1024 * 1024)
            .with_pixel_format(4);
        assert_eq!(budgeted.memory_budget_bytes(), 16 * 1024 * 1024);
        assert_eq!(budgeted.framebuffer_preferred_format(), 4);
        assert!(!budgeted.prefers_dark_mode());
        let dark_host = ScratchOsPlatform::new("NightKernel")
            .with_dark_mode(true)
            .with_power_state(HostPowerState::BatteryLow)
            .with_thermal_state(HostThermalState::Serious)
            .with_network_type(HostNetworkType::Wifi)
            .with_display_scale_milli(2000)
            .with_touch_support(true);
        assert!(dark_host.prefers_dark_mode());
        assert_eq!(dark_host.power_state(), HostPowerState::BatteryLow);
        assert_eq!(dark_host.thermal_state(), HostThermalState::Serious);
        assert_eq!(dark_host.network_type(), HostNetworkType::Wifi);
        assert_eq!(dark_host.display_scale_milli(), 2000);
        assert!(dark_host.supports_clipboard());
        assert!(dark_host.supports_touch());
    }
}
