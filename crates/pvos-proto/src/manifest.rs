//! App manifest — the app's contract with PVOS, stored signed at
//! `/apps/<id>/manifest`. Wire shape: doc 05 §1.

use serde::{Deserialize, Serialize};

use crate::{AppId, CapKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    User,
    System,
}

/// `"integrated"` | `{"isolated":{"forest":"<ref>"}}` (doc 00 §3.5).
/// Externally tagged gives exactly that shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Residency {
    Integrated,
    Isolated { forest: String },
}

/// `scope_hint` is resolved to a concrete `Scope` at grant time
/// (e.g. `"own-region"` → `/apps/<id>/data`; doc 05 §1 notes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ScopeHint {
    Named(String),
    List(Vec<String>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapRequest {
    pub kind: CapKind,
    pub scope_hint: ScopeHint,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CapRequests {
    #[serde(default)]
    pub required: Vec<CapRequest>,
    #[serde(default)]
    pub optional: Vec<CapRequest>,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// One service method the API may call (PVOS D290). A scheduler callback
/// stays in `methods` and off this list. `companion` means the call waits
/// on the companion; a token cannot name it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiMethod {
    pub name: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub companion: bool,
}

/// A service this app offers (behavior plane — empty in M1; doc 06).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceDecl {
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>, // pvfs:// ref to the interface schema
    #[serde(default)]
    pub methods: Vec<String>,
    /// Methods the CLI and REST may call. Empty means this service has no
    /// API. A grant can still call anything in `methods`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api: Vec<ApiMethod>,
}

/// A service this app consumes; the version constraint drives negotiated
/// upgrade (doc 06, doc 02 §6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceRef {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub optional: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SurfaceMode {
    Iframe,
    Viewmodel,
    /// PVOS D387 (D385 §6) — Mode P: the app's signed private client, served
    /// on an origin of its own and framed by the desktop. Needs a `private`
    /// section.
    Private,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UiSurface {
    pub name: String,
    pub mode: SurfaceMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Ui {
    #[serde(default)]
    pub surfaces: Vec<UiSurface>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Runtime {
    /// `"native"` now; `"wasm"` is the future untrusted-app sandbox tier (D13).
    pub kind: String,
    pub entrypoint: String,
    /// PVOS D374 — helper programs the app starts itself: file names in its
    /// folder, beside the entrypoint. The install pins each as it pins the
    /// program (`integrity.sidecars`), and pvosd puts the pinned bytes beside
    /// the program it runs, so the app finds them next to its own program.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sidecars: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Integrity {
    /// Publisher signature over manifest + code (multi-publisher, future).
    /// Today the owner-signed forest write of the manifest + `ui/` nodes is
    /// the integrity guarantee; this stays optional until publisher keys land.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
    /// Content-address (digest) of the app's `ui/` subtree (M3.7 §8b). pvosd
    /// pins this and re-checks the live `/apps/<id>/ui` root against it before
    /// serving assets from the forest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_root: Option<String>,
    /// PVOS D335 — the BLAKE3 hash of the app's program, kept in the forest as
    /// a blob at `/apps/<id>/bin/<seq>-<hash>`. pvosd runs that blob (checked
    /// against this hash), not a file on disk. Set by the install, never by
    /// the caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary: Option<String>,
    /// PVOS D374 — each sidecar's BLAKE3 hash (`runtime.sidecars`), kept in
    /// the forest at `/apps/<id>/sidecars/<name>/<seq>-<hash>`. Set by the
    /// install, never by the caller.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub sidecars: std::collections::BTreeMap<String, String>,
    /// PVOS D387 — the digest of the app's private client as imported at
    /// `/apps/<id>/private` (the `ui_root` digest, over that folder). Set by
    /// the install, after the publisher's signature verified, never by the
    /// caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_root: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppManifest {
    pub id: AppId,
    pub version: String,
    pub api_version: u32,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>, // "key:<hex>"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// PVOS D209: the app's icon, as a path inside its own `ui/` bundle
    /// (e.g. `"icon.svg"`) — so the bytes are covered by the
    /// `integrity.ui_root` pin and arrive with the install. PNG, JPEG, WebP,
    /// GIF or SVG. (Was documented as a `pvfs://` node ref and never read; a
    /// node ref would have pvosd read any forest node for a browser.)
    pub icon: Option<String>,
    pub tier: Tier,
    pub residency: Residency,
    #[serde(default)]
    pub capabilities: CapRequests,
    #[serde(default)]
    pub node_types: Vec<String>,
    #[serde(default)]
    pub services_provided: Vec<ServiceDecl>,
    #[serde(default)]
    pub services_consumed: Vec<ServiceRef>,
    #[serde(default)]
    pub ui: Ui,
    #[serde(default)]
    pub headless: bool,
    /// D18: this app touches infrastructure (or other admin-tier concerns)
    /// directly and may NEVER be shared below admin — the sharing path
    /// refuses, as a property of the app rather than a policy someone must
    /// remember.
    #[serde(default)]
    pub admin_only: bool,
    /// PVOS D259 — the things a member may be allowed to do in this app, one
    /// grant each (Settings → Members). The app asks `pvos.actors.holds
    /// {actor, app_action}` about its own names only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_actions: Vec<MemberAction>,
    /// PVOS D391 — the app asks to work on each person's data while they are
    /// away (a D336 job grant). Nobody is signed up by the install: each
    /// person allows it with their own key when they install the app for
    /// themselves (Apps → Install). Needs `pvos.store` among the services
    /// the app consumes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background_work: Option<BackgroundWork>,
    /// D63: minimum daemon protocol versions this app needs. pvosd checks
    /// them at launch and refuses (with a clear message, not a panic) when
    /// the live daemon is below the floor. Absent/zero = no floor beyond
    /// the baseline every daemon has always met.
    #[serde(default)]
    pub requires: Requires,
    pub runtime: Runtime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity: Option<Integrity>,
    /// PVOS D387 (D385 §4) — what this app keeps private: a browser client
    /// signed by its publisher, served on its own origin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private: Option<PrivateSection>,
}

/// PVOS D387 (D385 §4) — a manifest's `private` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateSection {
    pub client: PrivateClient,
    /// Which relay features the app may use (D385 §7). Kept for step 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<PrivateRelay>,
    /// One line shown at install and on the app's info (1–200 characters).
    pub summary: String,
}

/// PVOS D387 — the private client: where it is in the package, the host it
/// is served on, and the keys its bundle must be signed by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateClient {
    /// The folder in the app's package, a plain name. Default `private`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle: Option<String>,
    /// The first label of the origin it is served on: `<host>.<domain>`.
    pub host: String,
    /// The publisher's keys, `p256:<base64url of the 65-byte point>`.
    pub publisher: Vec<String>,
}

impl PrivateClient {
    /// The package folder holding the client.
    pub fn bundle_dir(&self) -> &str {
        self.bundle.as_deref().unwrap_or("private")
    }
}

/// PVOS D387 (D385 §7) — the relay features a private app may use. Nothing
/// reads these before step 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PrivateRelay {
    #[serde(default, skip_serializing_if = "is_false")]
    pub mailboxes: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub channels: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub blobs: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub archive: bool,
}

/// PVOS D387 — first labels a private client may not take: they are PVOS's
/// own, or what people expect to find on a domain.
pub const RESERVED_PRIVATE_HOSTS: &[&str] = &["share", "www", "api", "pvos", "mail", "auth"];

/// PVOS D387 — the most publisher keys a private client names.
pub const MAX_PUBLISHER_KEYS: usize = 4;

/// PVOS D387 — whether `host` may be a private client's first label: 1–32 of
/// `a-z 0-9 -`, not starting or ending with `-`, not reserved.
pub fn private_host_ok(host: &str) -> bool {
    (1..=32).contains(&host.len())
        && host.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !host.starts_with('-')
        && !host.ends_with('-')
        && !RESERVED_PRIVATE_HOSTS.contains(&host)
}

/// PVOS D387 — the 65 bytes of a `p256:` publisher key, if it is one: base64
/// url-safe without padding, an uncompressed point (`0x04` first). Whether
/// the bytes are a point is proved when the key's signature verifies.
pub fn parse_p256_key(key: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    let b64 = key.strip_prefix("p256:")?;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b64).ok()?;
    (raw.len() == 65 && raw[0] == 0x04).then_some(raw)
}

/// PVOS D387 — refuse a manifest whose private parts are wrong, with the
/// reason: a `private` surface without a section, more than one, or a
/// section with a bad bundle folder, host, key list or summary.
pub fn check_private(m: &AppManifest) -> Result<(), String> {
    let private_surfaces = m.ui.surfaces.iter().filter(|s| s.mode == SurfaceMode::Private).count();
    let Some(p) = &m.private else {
        if private_surfaces > 0 {
            return Err("a 'private' surface needs a 'private' section".into());
        }
        return Ok(());
    };
    if private_surfaces != 1 {
        return Err("a private app has exactly one surface with mode 'private'".into());
    }
    let dir = p.client.bundle_dir();
    if !(1..=64).contains(&dir.len())
        || dir.starts_with('.')
        || !dir.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
    {
        return Err(format!("private.client.bundle '{dir}': a plain folder name, 1–64 of A-Z a-z 0-9 . _ -"));
    }
    if !private_host_ok(&p.client.host) {
        return Err(format!(
            "private.client.host '{}': 1–32 of a-z 0-9 -, not starting or ending with '-', and not one of {}",
            p.client.host,
            RESERVED_PRIVATE_HOSTS.join(", ")
        ));
    }
    let keys = &p.client.publisher;
    if keys.is_empty() || keys.len() > MAX_PUBLISHER_KEYS {
        return Err(format!("private.client.publisher: 1–{MAX_PUBLISHER_KEYS} keys"));
    }
    let mut seen = std::collections::HashSet::new();
    for k in keys {
        if parse_p256_key(k).is_none() {
            return Err(format!(
                "private.client.publisher: '{k}' is not a P-256 key (p256: and 65 bytes, base64url, 0x04 first)"
            ));
        }
        if !seen.insert(k.as_str()) {
            return Err(format!("private.client.publisher: '{k}' is named twice"));
        }
    }
    let summary = p.summary.trim();
    if summary.is_empty() || p.summary.chars().count() > 200 || p.summary.contains(['\n', '\r']) {
        return Err("private.summary: one line of 1–200 characters".into());
    }
    Ok(())
}

/// PVOS D391 — a manifest's `background_work`: why the app works while the
/// person is away. It finishes the sentence "<app> asks to work while you're
/// away: …".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackgroundWork {
    /// One line, 1–120 characters.
    pub reason: String,
}

/// PVOS D391 — refuse a bad `background_work`, with the reason: one line of
/// 1–120 characters, and only for an app that consumes `pvos.store` (a job
/// grant opens the app's store for one person and nothing else).
pub fn check_background_work(m: &AppManifest) -> Result<(), String> {
    let Some(b) = &m.background_work else { return Ok(()) };
    let reason = b.reason.trim();
    if reason.is_empty() || b.reason.chars().count() > 120 || b.reason.contains(['\n', '\r']) {
        return Err("background_work.reason: one line of 1–120 characters".into());
    }
    if !m.services_consumed.iter().any(|s| s.name == "pvos.store") {
        return Err(
            "background_work needs pvos.store among services_consumed: the work it allows is on what the app keeps \
             for each person there"
                .into(),
        );
    }
    Ok(())
}

/// PVOS D259 — one thing a member may be allowed to do in an app.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberAction {
    /// Lower case, 1–32 of `a-z 0-9 _ - .`, starting with a letter.
    pub name: String,
    /// What it lets the member do, in a line (at most 120 characters).
    pub description: String,
}

/// PVOS D259 — the most member actions an app may declare.
pub const MAX_MEMBER_ACTIONS: usize = 32;

/// PVOS D259 — whether `name` is a well-formed member-action name.
pub fn member_action_name_ok(name: &str) -> bool {
    let mut chars = name.chars();
    name.len() <= 32
        && chars.next().is_some_and(|c| c.is_ascii_lowercase())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "_-.".contains(c))
}

/// PVOS D259 — refuse a bad `member_actions` list, with the reason.
pub fn check_member_actions(actions: &[MemberAction]) -> Result<(), String> {
    if actions.len() > MAX_MEMBER_ACTIONS {
        return Err(format!("at most {MAX_MEMBER_ACTIONS} member actions"));
    }
    let mut seen = std::collections::HashSet::new();
    for a in actions {
        if !member_action_name_ok(&a.name) {
            return Err(format!(
                "member action '{}': a name is lower case, 1–32 of a-z 0-9 _ - ., starting with a letter",
                a.name
            ));
        }
        if !seen.insert(a.name.as_str()) {
            return Err(format!("member action '{}' is declared twice", a.name));
        }
        if a.description.trim().is_empty() || a.description.chars().count() > 120 {
            return Err(format!("member action '{}': a description is one line of 1–120 characters", a.name));
        }
    }
    Ok(())
}

/// PVOS D374 — the most sidecars an app may name.
pub const MAX_SIDECARS: usize = 8;

/// PVOS D374 — refuse a bad `runtime.sidecars` list, with the reason. A name
/// is a plain file name beside the entrypoint: 1–64 of letters, digits, `.`,
/// `_` and `-`, not starting with `.`, and not the entrypoint's own name.
pub fn check_sidecars(runtime: &Runtime) -> Result<(), String> {
    if runtime.sidecars.len() > MAX_SIDECARS {
        return Err(format!("at most {MAX_SIDECARS} sidecars"));
    }
    let program = runtime.entrypoint.rsplit('/').next().unwrap_or_default();
    let mut seen = std::collections::HashSet::new();
    for name in &runtime.sidecars {
        let ok = (1..=64).contains(&name.len())
            && !name.starts_with('.')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
        if !ok {
            return Err(format!(
                "sidecar '{name}': a name is a file name beside the entrypoint, 1–64 of A-Z a-z 0-9 . _ -, not starting with '.'"
            ));
        }
        if name == program {
            return Err(format!("sidecar '{name}' is the entrypoint itself"));
        }
        if !seen.insert(name.as_str()) {
            return Err(format!("sidecar '{name}' is named twice"));
        }
    }
    Ok(())
}

/// Minimum daemon protocol versions an app declares (D63). Monotonic
/// integers: the app runs on `installed >= min`. `0` means "any".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Requires {
    /// Minimum `pvfs_proto::PROTO_VERSION` (the PVFS wire protocol).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub pvfs_proto: u32,
    /// Minimum `pvos_proto::API_VERSION` (the Channel-2 shell↔app contract).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub pvos_api: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

#[cfg(test)]
mod d387_private_tests {
    use super::*;

    const KEY: &str = "p256:BAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn manifest(private: Option<serde_json::Value>, mode: &str) -> AppManifest {
        let mut v = serde_json::json!({
            "id": "chat", "version": "1.0.0", "api_version": 1, "display_name": "Chat",
            "tier": "user", "residency": "integrated",
            "runtime": { "kind": "native", "entrypoint": "./run.sh" },
            "ui": { "surfaces": [ { "name": "main", "mode": mode } ] }
        });
        if let Some(p) = private {
            v["private"] = p;
        }
        serde_json::from_value(v).expect("a manifest")
    }

    fn section(host: &str, keys: &[&str], summary: &str) -> serde_json::Value {
        serde_json::json!({ "client": { "host": host, "publisher": keys }, "summary": summary })
    }

    #[test]
    fn the_test_key_is_a_well_formed_p256_key() {
        assert_eq!(parse_p256_key(KEY).map(|k| k.len()), Some(65));
        assert!(parse_p256_key("p256:AAAA").is_none());
        assert!(parse_p256_key(&KEY.replace("p256:", "k256:")).is_none());
    }

    #[test]
    fn a_private_section_round_trips_and_checks() {
        let m = manifest(Some(section("ebchat", &[KEY], "Only your devices can read them.")), "private");
        check_private(&m).expect("fine");
        let back: AppManifest = serde_json::from_str(&serde_json::to_string(&m).unwrap()).unwrap();
        assert_eq!(back, m);
        assert_eq!(m.private.as_ref().unwrap().client.bundle_dir(), "private");
    }

    #[test]
    fn a_manifest_without_private_parts_is_untouched() {
        check_private(&manifest(None, "viewmodel")).expect("fine");
        let text = serde_json::to_string(&manifest(None, "viewmodel")).unwrap();
        assert!(!text.contains("private"), "{text}");
    }

    #[test]
    fn bad_private_parts_are_refused() {
        let bad = |p: Option<serde_json::Value>, mode: &str| check_private(&manifest(p, mode)).unwrap_err();
        assert!(bad(None, "private").contains("needs a 'private' section"));
        assert!(bad(Some(section("ebchat", &[KEY], "x")), "viewmodel").contains("exactly one"));
        for host in ["", "-a", "a-", "A", "a.b", "share", "www", &"a".repeat(33)] {
            assert!(bad(Some(section(host, &[KEY], "x")), "private").contains("host"), "{host}");
        }
        assert!(bad(Some(section("chat", &[], "x")), "private").contains("1–4 keys"));
        assert!(bad(Some(section("chat", &[KEY, KEY], "x")), "private").contains("twice"));
        assert!(bad(Some(section("chat", &["p256:AAAA"], "x")), "private").contains("not a P-256 key"));
        assert!(bad(Some(section("chat", &[KEY], " ")), "private").contains("summary"));
        assert!(bad(Some(section("chat", &[KEY], "a\nb")), "private").contains("summary"));
        let mut s = section("chat", &[KEY], "x");
        s["client"]["bundle"] = "../up".into();
        assert!(bad(Some(s), "private").contains("bundle"));
    }
}
