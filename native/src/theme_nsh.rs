use crate::themes::layout::{BackdropBlending, BackdropMaterial, GlassStyle, WindowBackdrop};

pub(crate) trait WindowBackdropNsh {
    fn to_desktop(self) -> nsh_core::desktop::Backdrop;
}

impl WindowBackdropNsh for WindowBackdrop {
    fn to_desktop(self) -> nsh_core::desktop::Backdrop {
        use nsh_core::desktop::Backdrop;
        match self {
            Self::None => Backdrop::None,
            Self::Window => Backdrop::Window,
            Self::Sidebar => Backdrop::Sidebar,
            Self::Popover => Backdrop::Popover,
            Self::Hud => Backdrop::Hud,
        }
    }
}

pub(crate) trait BackdropMaterialNsh {
    fn to_macos(self) -> nsh_core::MacOsBackdropMaterial;
}

impl BackdropMaterialNsh for BackdropMaterial {
    fn to_macos(self) -> nsh_core::MacOsBackdropMaterial {
        use nsh_core::MacOsBackdropMaterial as M;
        match self {
            Self::Titlebar => M::Titlebar,
            Self::Selection => M::Selection,
            Self::Menu => M::Menu,
            Self::Popover => M::Popover,
            Self::Sidebar => M::Sidebar,
            Self::HeaderView => M::HeaderView,
            Self::Sheet => M::Sheet,
            Self::WindowBackground => M::WindowBackground,
            Self::HudWindow => M::HudWindow,
            Self::FullScreenUI => M::FullScreenUI,
            Self::ToolTip => M::ToolTip,
            Self::ContentBackground => M::ContentBackground,
            Self::UnderWindowBackground => M::UnderWindowBackground,
            Self::UnderPageBackground => M::UnderPageBackground,
        }
    }
}

pub(crate) trait BackdropBlendingNsh {
    fn to_macos(self) -> nsh_core::MacOsBackdropBlending;
}

impl BackdropBlendingNsh for BackdropBlending {
    fn to_macos(self) -> nsh_core::MacOsBackdropBlending {
        match self {
            Self::WithinWindow => nsh_core::MacOsBackdropBlending::WithinWindow,
            Self::BehindWindow => nsh_core::MacOsBackdropBlending::BehindWindow,
        }
    }
}

pub(crate) trait GlassStyleNsh {
    fn to_nsh(self) -> nsh_core::Glass;
}

impl GlassStyleNsh for GlassStyle {
    fn to_nsh(self) -> nsh_core::Glass {
        match self {
            Self::Regular => nsh_core::GlassEffect::Regular.into(),
            Self::Clear => nsh_core::GlassEffect::Clear.into(),
            Self::RegularInteractive => nsh_core::GlassEffect::Regular.interactive(),
        }
    }
}
