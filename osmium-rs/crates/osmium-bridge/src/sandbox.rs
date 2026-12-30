//! Built-in Osmium capability sandbox and fallback raster font primitives.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Permission {
    NetClient,
    FsSharedRead,
    FsSharedWrite,
    AudioPlayback,
    ClipboardRead,
    SystemNotify,
    StatusPill,
}

impl Permission {
    pub const ALL: [Permission; 7] = [
        Permission::NetClient,
        Permission::FsSharedRead,
        Permission::FsSharedWrite,
        Permission::AudioPlayback,
        Permission::ClipboardRead,
        Permission::SystemNotify,
        Permission::StatusPill,
    ];

    pub fn bit(self) -> u32 {
        match self {
            Permission::NetClient => 1 << 0,
            Permission::FsSharedRead => 1 << 1,
            Permission::FsSharedWrite => 1 << 2,
            Permission::AudioPlayback => 1 << 3,
            Permission::ClipboardRead => 1 << 4,
            Permission::SystemNotify => 1 << 5,
            Permission::StatusPill => 1 << 6,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Permission::NetClient => "net_client",
            Permission::FsSharedRead => "fs_shared_read",
            Permission::FsSharedWrite => "fs_shared_write",
            Permission::AudioPlayback => "audio_playback",
            Permission::ClipboardRead => "clipboard_read",
            Permission::SystemNotify => "system_notify",
            Permission::StatusPill => "status_pill",
        }
    }

    pub fn from_name(name: &str) -> Option<Permission> {
        match name.trim() {
            "net_client" => Some(Permission::NetClient),
            "fs_shared_read" => Some(Permission::FsSharedRead),
            "fs_shared_write" => Some(Permission::FsSharedWrite),
            "audio_playback" => Some(Permission::AudioPlayback),
            "clipboard_read" => Some(Permission::ClipboardRead),
            "system_notify" => Some(Permission::SystemNotify),
            "status_pill" => Some(Permission::StatusPill),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PermissionSet(u32);

impl PermissionSet {
    pub const NONE: PermissionSet = PermissionSet(0);

    pub const fn empty() -> Self {
        Self(0)
    }

    pub fn all() -> Self {
        let mut s = Self::empty();
        for p in Permission::ALL {
            s.insert(p);
        }
        s
    }

    pub fn insert(&mut self, p: Permission) {
        self.0 |= p.bit();
    }

    pub fn remove(&mut self, p: Permission) {
        self.0 &= !p.bit();
    }

    pub fn contains(self, p: Permission) -> bool {
        (self.0 & p.bit()) != 0
    }

    pub fn bits(self) -> u32 {
        self.0
    }

    pub fn from_list(text: &str) -> Self {
        let mut set = Self::empty();
        for token in text.split(|c: char| c == ',' || c.is_whitespace()) {
            if let Some(p) = Permission::from_name(token) {
                set.insert(p);
            }
        }
        set
    }

    pub fn to_csv(self) -> String {
        Permission::ALL
            .iter()
            .filter(|p| self.contains(**p))
            .map(|p| p.name())
            .collect::<Vec<_>>()
            .join(",")
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Glyph {
    pub width: u8,
    pub height: u8,
    pub xoff: i8,
    pub yoff: i8,
    pub advance_q8: u16,
    pub offset: u32,
}

#[derive(Clone, Debug)]
pub struct Font {
    pub line_height: u16,
    pub ascent: i16,
    pub advance_px: u16,
    pub bitmap: Vec<u8>,
}

impl Font {
    pub fn fallback(line_height: u16, ascent: i16, advance_px: u16) -> Self {
        Self { line_height, ascent, advance_px, bitmap: Vec::new() }
    }

    pub fn has_char(&self, ch: char) -> bool {
        ch.is_ascii()
    }

    pub fn glyph(&self, _ch: char) -> Option<Glyph> {
        Some(Glyph {
            width: 0,
            height: 0,
            xoff: 0,
            yoff: 0,
            advance_q8: self.advance_px.saturating_mul(256),
            offset: 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Permission, PermissionSet};

    #[test]
    fn permission_set_roundtrips_csv() {
        let mut set = PermissionSet::empty();
        set.insert(Permission::NetClient);
        set.insert(Permission::StatusPill);
        assert!(set.contains(Permission::NetClient));
        assert!(!set.contains(Permission::AudioPlayback));
        assert_eq!(set.to_csv(), "net_client,status_pill");
        let parsed = PermissionSet::from_list("net_client, audio_playback, unknown");
        assert!(parsed.contains(Permission::NetClient));
        assert!(parsed.contains(Permission::AudioPlayback));
        assert!(!parsed.contains(Permission::ClipboardRead));
    }
}
