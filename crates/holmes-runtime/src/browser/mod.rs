//! Native cross-platform headless/interactive browser engine (`#93`).
//!
//! Submodules:
//! - [`cdp`]: Lightweight JSON-RPC 2.0 `sessionId`-multiplexed CDP WebSocket client.
//! - [`installer`]: Five-platform standalone Chrome for Testing (CfT) / Playwright ARM64 installer & doctor.
//! - [`launcher`]: Zero-Keyring process spawner & per-Case `BrowserManager`.
//! - [`network`]: Bounded per-slot network capture ring for sitemap, dump, replay, and dual diff.
//! - [`slot`]: Isolated `BrowserContext` slot with `Fetch` Scope/ban/scheme interception,
//!   Origin-Pinned header injection (`#89`), embedded JS hooks, JEV snapshots, and Vault sync.

pub mod cdp;
pub mod installer;
pub mod launcher;
pub mod network;
pub mod slot;

pub use cdp::{CdpClient, CdpEvent, DEFAULT_CDP_CALL_TIMEOUT, DEFAULT_CDP_CONNECT_TIMEOUT};
pub use installer::{
    BrowserDoctorCheck, BrowserDoctorReport, BrowserInstallOptions, BrowserPlatform,
    BrowserRuntimeStatus, DEFAULT_CFT_MIRROR, PINNED_CFT_VERSION, Sha256Receipt, browser_doctor,
    browser_install, browser_status, extract_zip_safely, is_inside_case_workspace,
    locate_managed_or_system_browser_binary,
};
pub use launcher::{
    BrowserLauncher, BrowserManager, SpawnedBrowserProcess, ZERO_KEYRING_MANDATORY_FLAGS,
    sanitize_slot_name,
};
pub use network::{
    BROWSER_BODY_WAIT_TIMEOUT_MS, BoundedSeqCursor, CapturedNetworkExchange,
    MAX_SLOT_NETWORK_EXCHANGES, NetworkCaptureRing, ReplayOverrides, ResolvedReplaySpec,
    is_pure_static_browser_asset_exchange,
};
pub use slot::{
    BrowserActionRequest, BrowserScreenshotPayload, BrowserSlot, BrowserSlotSummary,
    CapturedJsDialog, sync_browser_captures_to_case_vault,
};
