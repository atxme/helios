use super::{
    associated_profile_paths, sanitize_stem, window_size_for, Path, PathBuf,
    LEGACY_PROFILE_EXTENSION, PROFILE_EXTENSION,
};
use orion_core::ClientProfile;
use orion_engine::{ConfigView, ProfileDraft, ProfileView};

fn profile(name: &str) -> ClientProfile {
    let pair = aether::wg::generate_keypair().expect("keypair");
    let gateway = aether::wg::generate_keypair().expect("keypair");
    ClientProfile {
        name: name.into(),
        endpoint: "203.0.113.10:51820".into(),
        private_key: pair.private_key.duplicate(),
        peer_public_key: gateway.public_key,
        preshared_key: Some("cHNrLXN0YXRpcXVlLWhvcnMtYmFuZGU=".into()),
        address: Some("100.64.1.2/32".into()),
        ..ClientProfile::default()
    }
}

/// The payload the screen actually sends must deserialise.
///
/// This is the test whose absence let `missing field peerPublicKey` reach a
/// user. The TypeScript suite mocks `invoke`, so it never encodes anything;
/// the Rust suite builds `ProfileDraft` directly, so it never decodes
/// anything. The names only have to agree at the boundary, and nothing was
/// standing there.
///
/// The JSON below is written by hand, in the shape `api.ts` produces —
/// snake_case for everything the profile carries, camelCase for the two
/// intents. Deriving it from the struct would test serde against itself
/// and prove nothing.
#[test]
fn the_frontend_payload_deserialises() {
    let payload = serde_json::json!({
        "name": "poste-windows",
        "endpoint": "86.229.12.86:51820",
        "peer_public_key": "6Y8gpK+aOPbZvSnQnIbdQGTBoe5trFFWksGJVKlH3wk=",
        "address": "100.109.177.86/32",
        "address_v6": "fd3c:91a2:7e04::2/128",
        "allowed_ips": "0.0.0.0/0",
        "persistent_keepalive": 25,
        "heliosd_url": null,
        "key_negotiation": null,
        "useStagedKey": true,
        "clearPresharedKey": false,
    });

    let draft: ProfileDraft = serde_json::from_value(payload).expect(
        "le brouillon envoyé par l'écran doit se décoder : c'est ici que les noms \
             doivent concorder",
    );
    assert_eq!(draft.name, "poste-windows");
    assert_eq!(
        draft.peer_public_key,
        "6Y8gpK+aOPbZvSnQnIbdQGTBoe5trFFWksGJVKlH3wk="
    );
    assert_eq!(draft.address.as_deref(), Some("100.109.177.86/32"));
    assert_eq!(draft.address_v6.as_deref(), Some("fd3c:91a2:7e04::2/128"));
    assert_eq!(draft.persistent_keepalive, 25);
    assert!(draft.use_staged_key);
    assert!(!draft.clear_preshared_key);
}

/// The two optional intents may be absent entirely.
#[test]
fn a_payload_without_intents_defaults_to_touching_no_secret() {
    let payload = serde_json::json!({
        "name": "poste",
        "endpoint": "203.0.113.10:51820",
        "peer_public_key": "cHVibGlj",
        "address": null,
        "allowed_ips": "0.0.0.0/0",
        "persistent_keepalive": 25,
        "heliosd_url": null,
        "key_negotiation": null,
    });
    let draft: ProfileDraft = serde_json::from_value(payload).expect("decode");
    assert_eq!(draft.address_v6, None, "a payload without it means no IPv6");
    assert!(!draft.use_staged_key, "aucune clé adoptée sans demande");
    assert!(!draft.clear_preshared_key, "aucun PSK retiré sans demande");
}

/// **The** property of this lot: no secret crosses the Tauri IPC.
///
/// The check is on the serialised bytes rather than on a list of fields we
/// remembered to omit. A field added later that happens to carry a secret
/// fails here, not in a WebView memory dump.
#[test]
fn no_secret_is_ever_serialised_towards_the_interface() {
    let profile = profile("poste");
    let private_key = profile.private_key.duplicate();
    let psk = profile
        .preshared_key
        .as_ref()
        .map(aether::SecretString::duplicate)
        .expect("psk");

    let config = orion_core::ClientConfig {
        profiles: vec![profile],
        selected: Some("poste".into()),
        locked: Vec::new(),
    };
    let json = serde_json::to_string(&ConfigView::from(&config)).expect("serialise");

    assert!(
        !json.contains(private_key.expose()),
        "la clé privée traverse l'IPC :\n{json}"
    );
    assert!(
        !json.contains(psk.expose()),
        "le PSK statique traverse l'IPC"
    );
    // What the screen legitimately needs is still there.
    assert!(json.contains("publicKey") || json.contains("public_key"));
    assert!(json.contains("203.0.113.10:51820"));
}

/// The view states the *presence* of a secret, never its value.
#[test]
fn the_view_reports_presence_and_the_public_half() {
    let profile = profile("poste");
    let expected = profile.public_key().expect("public key");
    let view = ProfileView::from(&profile);

    assert!(view.has_private_key);
    assert!(view.has_static_psk);
    assert_eq!(view.public_key.as_deref(), Some(expected.as_str()));

    let bare = ClientProfile {
        name: "vide".into(),
        ..ClientProfile::default()
    };
    let view = ProfileView::from(&bare);
    assert!(!view.has_private_key);
    assert!(!view.has_static_psk);
    assert_eq!(view.public_key, None);
}

/// Each view has its size, and an unexpected label must not produce a
/// degenerate window: it falls back to the startup view.
#[test]
fn each_view_has_its_size_and_unknown_falls_back_to_connect() {
    let connect = window_size_for("connect");
    assert_eq!(window_size_for("unknown"), connect);
    assert_ne!(window_size_for("profiles"), connect);
    assert_ne!(window_size_for("logs"), connect);
    // The profile form is the most demanding view of the three.
    for view in ["connect", "logs"] {
        assert!(window_size_for("profiles").0 >= window_size_for(view).0);
    }
    // No size drops below the minimum declared in tauri.conf.json.
    let config: serde_json::Value =
        serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
    let window = &config["app"]["windows"][0];
    let (min_w, min_h) = (
        window["minWidth"].as_f64().expect("minWidth"),
        window["minHeight"].as_f64().expect("minHeight"),
    );
    for view in ["connect", "profiles", "certificates", "speedtest", "logs"] {
        let (w, h) = window_size_for(view);
        assert!(w >= min_w, "{view} : {w} < {min_w}");
        assert!(h >= min_h, "{view} : {h} < {min_h}");
    }
}

/// The frontend names the export, it doesn't place it. Anything that
/// could designate another directory must disappear from the label.
#[test]
fn the_export_name_cannot_designate_another_path() {
    assert_eq!(
        sanitize_stem("orion-journal-2026-07-23"),
        "orion-journal-2026-07-23"
    );
    assert_eq!(sanitize_stem("../../etc/passwd"), "etcpasswd");
    assert_eq!(
        sanitize_stem("C:\\Windows\\System32\\x"),
        "CWindowsSystem32x"
    );
    assert_eq!(sanitize_stem("journal.log.exe"), "journallogexe");
    // An empty or entirely filtered label falls back to a default name
    // rather than producing a hidden ".log" file.
    assert_eq!(sanitize_stem(""), "orion-journal");
    assert_eq!(sanitize_stem("../.."), "orion-journal");
    assert_eq!(sanitize_stem(&"a".repeat(200)).len(), 64);
}

#[test]
fn cargo_run_server_aligns_with_the_tauri_dev_url() {
    let config: serde_json::Value =
        serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
    let expected = format!("http://localhost:{}", super::FRONTEND_DEV_PORT);

    assert_eq!(config["build"]["devUrl"].as_str(), Some(expected.as_str()));
}

#[test]
fn tauri_configuration_enforces_a_csp_and_freezes_prototypes() {
    let config: serde_json::Value =
        serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
    let security = &config["app"]["security"];
    let csp = security["csp"].as_str().expect("Tauri CSP required");

    assert_eq!(security["freezePrototype"], true);
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("script-src 'self'"));
    assert!(!csp.contains("unsafe-eval"));
    assert!(!csp.contains("script-src *"));
    assert!(!csp.contains("connect-src *"));
}

#[test]
fn bundle_declares_association_and_linux_capability() {
    let config: serde_json::Value =
        serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
    let association = &config["bundle"]["fileAssociations"][0];
    assert_eq!(
        association["ext"],
        serde_json::json!([PROFILE_EXTENSION]),
        "the registered extension is the one the tooling writes"
    );
    assert_eq!(
        config["bundle"]["linux"]["deb"]["postInstallScript"],
        "linux/postinst"
    );
    assert!(config["bundle"]["linux"]["deb"]["depends"]
        .as_array()
        .unwrap()
        .iter()
        .any(|dependency| dependency == "libcap2-bin"));
    let postinst = include_str!("../linux/postinst");
    assert!(postinst.contains("setcap cap_net_admin=ep"));
}

#[test]
fn windows_bundle_ships_wireguard_and_requires_timestamped_signtool() {
    let config: serde_json::Value =
        serde_json::from_str(include_str!("../tauri.windows.conf.json")).unwrap();
    assert_eq!(
        config["bundle"]["resources"]["../../../resources-windows/"],
        "resources-windows/"
    );
    assert!(
        config["bundle"].get("externalBin").is_none(),
        "Orion ships no sidecar: ceremonies run in the UI"
    );
    let args = config["bundle"]["windows"]["signCommand"]["args"]
        .as_array()
        .unwrap();
    assert!(args.iter().any(|arg| arg == "windows/sign-orion.ps1"));
    let signer = include_str!("../windows/sign-orion.ps1");
    for required in ["ORION_TIMESTAMP_URL", "/tr", "/td", "SHA256", "/tw"] {
        assert!(signer.contains(required), "missing element: {required}");
    }
}

/// A profile must not wear the icon of the application that opens it.
///
/// The chain is long enough to break silently: the registry key the
/// fragment writes is built from `productName` and the declared extension,
/// the icon it points at is installed by a resource entry, and the
/// component that carries the whole thing only reaches the package because
/// it is listed in `componentRefs`. Any one of the four moving alone
/// produces an installer that builds, installs, and shows the wrong icon.
#[test]
fn windows_bundle_gives_orion_profiles_their_own_icon() {
    let base: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
    let windows: serde_json::Value =
        serde_json::from_str(include_str!("../tauri.windows.conf.json")).unwrap();
    let fragment = include_str!("../windows/orion-profile-icon.wxs");

    let product = base["productName"].as_str().expect("product name");
    let progid = format!("{product}.{PROFILE_EXTENSION}");
    assert!(
        fragment.contains(&format!(r"Software\Classes\{progid}")),
        "the fragment must write under the ProgID the WiX template creates ({progid})"
    );
    assert!(fragment.contains(r#"Id="OrionProfileIcon""#));
    assert!(fragment.contains("[INSTALLDIR]orion-profile.ico"));

    let wix = &windows["bundle"]["windows"]["wix"];
    assert!(wix["fragmentPaths"]
        .as_array()
        .unwrap()
        .iter()
        .any(|path| path == "windows/orion-profile-icon.wxs"));
    assert!(wix["componentRefs"]
        .as_array()
        .unwrap()
        .iter()
        .any(|component| component == "OrionProfileIcon"));
    assert_eq!(
        windows["bundle"]["resources"]["icons/orion-profile.ico"], "orion-profile.ico",
        "the icon must be installed beside the executable the key points next to"
    );

    // An `.ico` is a set of images, and the small sizes are drawn
    // separately: a single frame scaled by the shell is what the file
    // exists to avoid.
    let icon = include_bytes!("../icons/orion-profile.ico");
    assert_eq!(
        &icon[0..4],
        &[0x00, 0x00, 0x01, 0x00],
        "ICO header expected"
    );
    assert!(
        u16::from_le_bytes([icon[4], icon[5]]) >= 5,
        "the icon must carry the small sizes drawn for them"
    );
}

/// The WiX fragment must stay well-formed XML, comments included.
///
/// `--` inside a comment body is illegal XML, and a command line quoted in
/// prose is the natural way to write one by accident. candle refuses the
/// file before reading an element, but the bundler logs its output at debug
/// level: the build then fails with `failed to run candle.exe` and no line
/// number, minutes into a release job that only runs on Windows.
#[test]
fn windows_wix_fragment_comments_are_well_formed() {
    let mut rest = include_str!("../windows/orion-profile-icon.wxs");
    while let Some(start) = rest.find("<!--") {
        let body = &rest[start + "<!--".len()..];
        let end = body.find("-->").expect("unterminated XML comment");
        assert!(
            !body[..end].contains("--"),
            "an XML comment must not contain `--`: {}",
            &body[..end]
        );
        rest = &body[end + "-->".len()..];
    }
}

#[test]
fn tauri_capabilities_stay_minimal() {
    let capabilities: serde_json::Value =
        serde_json::from_str(include_str!("../capabilities/default.json")).unwrap();
    assert_eq!(capabilities["windows"], serde_json::json!(["main"]));
    assert_eq!(
        capabilities["permissions"],
        serde_json::json!(["core:default"])
    );
}

#[test]
fn no_capability_launches_the_renewal_companion() {
    let capabilities = include_str!("../capabilities/default.json");
    assert!(
        !capabilities.contains("companion"),
        "no capability may grant the companion"
    );
    let main = include_str!("main.rs");
    assert!(
        !main.contains(&format!("{}_{}", "launch_certificate", "companion")),
        "the invoke handler must not register a companion launch"
    );
    assert!(
        !main.contains(&format!("{}_{}", "companion", "plugin")),
        "the companion plugin must not be installed"
    );
}

/// Orion no longer hands a rotation to `astra-signer`: the rotation screen
/// runs the ceremony itself, and nothing here may start that binary again.
#[test]
fn orion_no_longer_spawns_astra_signer() {
    // Split so this test's own scan does not match itself.
    let program = concat!("astra", "-signer");
    let launcher = concat!("spawn_", "astra_signer");
    for (name, source) in [
        ("launch.rs", include_str!("launch.rs")),
        ("main.rs", include_str!("main.rs")),
        (
            "commands/ceremonies.rs",
            include_str!("commands/ceremonies.rs"),
        ),
    ] {
        let code = without_line_comments(source);
        assert!(
            !code.contains(launcher),
            "{name} still defines or calls {launcher}"
        );
        assert!(
            !code.contains(&format!("\"{program}\"")),
            "{name} still names the {program} program"
        );
    }
    let main = without_line_comments(include_str!("main.rs"));
    assert!(
        !main.contains("mod companion"),
        "the companion launcher is gone"
    );
    assert!(
        !main.contains("mod astra;"),
        "the CA-TLS companion driver is gone"
    );
}

#[test]
fn association_only_forwards_orion_profiles() {
    let args = vec![
        "orion.exe".to_string(),
        format!("invitation.{PROFILE_EXTENSION}"),
        "--unexpected".to_string(),
        "other.json".to_string(),
    ];
    assert_eq!(
        associated_profile_paths(&args, Path::new("/profils")),
        vec![PathBuf::from(format!(
            "/profils/invitation.{PROFILE_EXTENSION}"
        ))]
    );
}

/// The extension changed; the documents already written did not.
///
/// A profile sitting on an operator's disk outlives the client that reads
/// it. Dropping the old suffix would turn a valid document into «format
/// inconnu» — and send the user back through an enrolment they have no
/// reason to redo.
#[test]
fn the_previous_extension_is_still_read() {
    let args = vec![
        "orion.exe".to_string(),
        format!("invitation.{LEGACY_PROFILE_EXTENSION}"),
    ];
    assert_eq!(
        associated_profile_paths(&args, Path::new("/profils")),
        vec![PathBuf::from(format!(
            "/profils/invitation.{LEGACY_PROFILE_EXTENSION}"
        ))]
    );
}

/// Windows matches an extension without regard to case, and so must the
/// filter: a document named `.Orion` is the same document.
#[test]
fn the_extension_is_matched_without_regard_to_case() {
    let args = vec!["orion.exe".to_string(), "Poste.Orion".to_string()];
    assert_eq!(
        associated_profile_paths(&args, Path::new("/profils")),
        vec![PathBuf::from("/profils/Poste.Orion")]
    );
}

/// The UI runs at the caller's level: the engine, not the window, is elevated.
///
/// `requireAdministrator` would make Windows start the UI elevated, and a
/// child started from it would inherit that token. `highestAvailable` is
/// refused for the same reason: on an administrator account it still elevates.
#[test]
fn the_manifest_asks_for_the_invoker_level() {
    let manifest = include_str!("../windows/orion-manifest.xml");
    assert!(manifest.contains(r#"level="asInvoker""#));
    assert!(manifest.contains(r#"uiAccess="false""#));
    assert!(!manifest.contains("requireAdministrator"));
    assert!(!manifest.contains("highestAvailable"));
    assert!(manifest.contains("Microsoft.Windows.Common-Controls"));
}

/// The window is built once the engine has answered, not at start-up.
#[test]
fn the_main_window_waits_for_the_engine() {
    let config: serde_json::Value =
        serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
    assert_eq!(config["app"]["windows"][0]["label"], "main");
    assert_eq!(
        config["app"]["windows"][0]["create"],
        serde_json::json!(false)
    );
}

/// The shipped client spawns nothing with its **own** token.
///
/// # The escalation this forbids
///
/// The manifest asks for `asInvoker`, but a UI started from an elevated shell
/// still runs elevated. A child process inherits its parent's token, so any
/// `std::process::Command` in a release build is
/// an Administrator process. A terminal launched that way would hand out
/// an admin shell for one click, with no UAC prompt of its own, to anyone
/// who can reach this window — or anything that can reach the command,
/// the webview included. It was written that way once.
///
/// Spawning is allowed again, but only through [`crate::launch`], which
/// refuses while Windows reports this process as elevated. This test keeps
/// the shortcut from coming back: the only `Command::new` left in this file
/// is the dev-only Vite server, behind `debug_assertions`.
#[test]
fn the_shipped_client_spawns_nothing_with_its_own_token() {
    let source = include_str!("main.rs");
    // Split so this test's own scan does not match itself.
    let needle = concat!("Command", "::new");
    let mut spawns = Vec::new();
    for (index, line) in source.lines().enumerate() {
        let code = line.split("//").next().unwrap_or("");
        if code.contains(needle) {
            spawns.push((index + 1, code.trim().to_string()));
        }
    }
    assert_eq!(
        spawns.len(),
        1,
        "a release build must spawn nothing with Orion's own token. Use `launch`. \
             Found: {spawns:?}"
    );
    let (line, _) = spawns[0];
    let before = source.lines().take(line - 1).collect::<Vec<_>>().join("\n");
    let guard = before
        .rfind("#[cfg(debug_assertions)]")
        .expect("the only spawn must sit behind #[cfg(debug_assertions)]");
    assert!(
        !before[guard..].contains("\n#[cfg("),
        "the spawn at line {line} is no longer the one guarded by debug_assertions"
    );
}

/// An elevated UI launches nothing, on any platform.
///
/// The predicate is portable on purpose: the Windows call that reads the
/// token cannot run here, but the decision made from its answer can.
#[test]
fn nothing_is_launched_from_an_elevated_ui() {
    assert!(!crate::launch::should_launch(true));
    assert!(crate::launch::should_launch(false));
}

/// Every launch asks Windows about elevation first.
///
/// Asserted on the source text, which is crude and is the only mechanism
/// available: the Windows half of `launch.rs` compiles nowhere here, and a
/// launch that skipped the check would still build and pass every other test
/// on every platform. Comments are ignored, so a comment cannot stand in for
/// the check.
#[test]
fn every_launch_checks_elevation_first() {
    let source = include_str!("launch.rs");
    let code: String = source
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    let needle = concat!("Command", "::new(");
    let check = "refuse_if_elevated()?";

    let mut launches = 0;
    for function in code.split("\npub fn ").skip(1) {
        let Some(launch) = function.find(needle) else {
            continue;
        };
        launches += 1;
        assert!(
            function[..launch].contains(check),
            "a launch is not preceded by `{check}` in `{}`",
            function.lines().next().unwrap_or("")
        );
    }
    assert!(
        launches >= 1,
        "the ssh terminal must launch through `Command`, found {launches}"
    );
    // One launch per public function, and none anywhere else: a private helper
    // that spawned would sit in the chunk of the function above it, behind that
    // function's check rather than its own.
    let total = code.matches(needle).count();
    assert_eq!(
        total, launches,
        "every launch must be the only one of its own `pub fn`, found {total} for {launches}"
    );

    let refusal = code
        .split("\npub fn ")
        .find(|function| function.starts_with("refuse_if_elevated()"))
        .expect("the elevation check must be present");
    assert!(
        refusal.contains("should_launch("),
        "the elevation check must decide through `should_launch`"
    );
}

/// What the enrollment screen receives carries the public half only.
///
/// The pending record holds three private keys; the views built from it, and
/// the invitation preview, are what crosses the IPC. Checked on the JSON the
/// WebView actually decodes.
#[test]
fn enrollment_commands_never_return_private_material() {
    use aether::certificates::encoding::{Fingerprint, Id16, MlDsa87Signature, WireGuardKey};
    use aether::key_negotiation::{
        encode_invitation_file, generate_ml_dsa_87_keypair, EnrollmentInvitation, ProtectionMode,
        ENROLLMENT_FORMAT_VERSION, ENROLLMENT_PROTOCOL_VERSION,
    };

    let (ca_private, ca_public) = generate_ml_dsa_87_keypair().expect("ca");
    let now = orion_engine::service::certificates::now_unix();
    let invitation = EnrollmentInvitation {
        format_version: ENROLLMENT_FORMAT_VERSION,
        protocol_version: ENROLLMENT_PROTOCOL_VERSION,
        invitation_id: Id16::new([1; 16]).expect("id"),
        gateway_wg_public_key: WireGuardKey::from_bytes([2; 32]),
        gateway_certificate_fingerprint: Fingerprint::from_bytes([4; 32]),
        server_name: "vpn.example.net".into(),
        operator_ca_public_key: aether::certificates::encoding::MlDsa87PublicKey::new(ca_public)
            .expect("ca key"),
        wireguard_proof_public_key: WireGuardKey::from_bytes([5; 32]),
        not_before_unix: now - 60,
        not_after_unix: now + 3_600,
        minimum_mode: ProtectionMode::MlKem,
        allow_readmission: false,
        operator_signature: MlDsa87Signature::placeholder(),
    }
    .sign(&ca_private)
    .expect("signed");
    let token = encode_invitation_file(&invitation);
    let preview = orion_engine::service::enrollment::invitation_preview_view(token.as_bytes(), now)
        .expect("preview");
    assert_eq!(preview.invitation_token, token);

    let pending = orion_core::enrollment::PendingEnrollment {
        invitation_id: invitation.invitation_id,
        request_id: Id16::new([6; 16]).expect("id"),
        requested_name: "poste-windows".into(),
        server_name: invitation.server_name.clone(),
        created_at_unix: now,
        invitation_expires_at_unix: invitation.not_after_unix,
    };
    for json in [
        serde_json::to_value(&preview).expect("preview json"),
        serde_json::to_value(vec![pending]).expect("pending json"),
    ] {
        let text = json.to_string().to_ascii_lowercase();
        for forbidden in ["private", "secret"] {
            assert!(!text.contains(forbidden), "{forbidden} in {text}");
        }
    }
}

/// Source with its line comments removed, so a comment cannot stand in for code.
fn without_line_comments(source: &str) -> String {
    source
        .lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The UI grants Administrators what an engine under another account reads,
/// before the elevation prompt, and nothing that changes the UI.
///
/// In `start`, the grant precedes `launch(`, the only function that calls
/// `ShellExecuteExW(`. The granted masks name no right that writes to, ends,
/// duplicates or re-permissions the process or its token.
#[test]
fn the_ui_grants_administrators_read_rights_before_the_prompt() {
    let launcher = without_line_comments(include_str!("engine_launch.rs"));
    let start = launcher
        .split("async fn launch_engine(")
        .nth(1)
        .and_then(|rest| rest.split("\nfn ").next())
        .expect("launch_engine is defined in engine_launch.rs");
    let launch = start
        .find("launch(&parameters)")
        .expect("launch_engine launches the engine");
    let grant = start
        .find("ui_access::let_administrators_observe_the_ui()")
        .expect("launch_engine grants Administrators their read rights");
    assert!(
        grant < launch,
        "the grant must come before the elevation prompt"
    );
    assert_eq!(
        launcher.matches("ShellExecuteExW(").count(),
        1,
        "one elevation call"
    );
    let shell = launcher
        .find("ShellExecuteExW(")
        .expect("the elevation call");
    let launch_fn = launcher.find("fn launch(").expect("launch is defined");
    assert!(launch_fn < shell, "the elevation call lives in launch");

    let access = without_line_comments(include_str!("ui_access.rs"));
    let granted: Vec<&str> = access
        .lines()
        .filter(|line| line.contains("UI_PROCESS_GRANT") || line.contains("UI_TOKEN_GRANT"))
        .collect();
    assert!(
        granted.len() >= 4,
        "the masks are defined and used: {granted:?}"
    );
    for line in &granted {
        for forbidden in [
            "PROCESS_ALL_ACCESS",
            "PROCESS_VM_",
            "PROCESS_TERMINATE",
            "PROCESS_DUP_HANDLE",
            "PROCESS_CREATE_",
            "PROCESS_SET_",
            "TOKEN_ADJUST",
            "TOKEN_DUPLICATE",
            "TOKEN_IMPERSONATE",
            "TOKEN_ASSIGN_PRIMARY",
            "GENERIC_ALL",
            "GENERIC_WRITE",
            "WRITE_DAC",
            "WRITE_OWNER",
            "MAXIMUM_ALLOWED",
        ] {
            assert!(!line.contains(forbidden), "{forbidden} is granted: {line}");
        }
    }
    for call in access.split("grant_administrators(").skip(1) {
        let line = call.lines().next().unwrap_or("");
        if line.contains("rights: u32") {
            continue;
        }
        assert!(
            line.contains("UI_PROCESS_GRANT)") || line.contains("UI_TOKEN_GRANT)"),
            "a grant passes another mask: {line}"
        );
    }
}

/// The engine restricts DLL search before it does anything else.
///
/// Comments are ignored, so a comment cannot stand in for the call. In `run`,
/// nothing may precede `SetDefaultDllDirectories(` but its own argument-less
/// `unsafe` block, and the logging, randomness and backend start-up come after.
#[test]
fn the_engine_restricts_dll_search_first() {
    let source = include_str!("engine_host.rs");
    let code: String = source
        .lines()
        .map(|line| line.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n");
    let body = code
        .split("pub fn run(")
        .nth(1)
        .expect("run is defined in engine_host.rs");
    let restriction = body
        .find("SetDefaultDllDirectories(")
        .expect("the engine restricts its DLL search");
    assert!(
        !body[..restriction].contains('('),
        "a call precedes the DLL restriction in engine_host::run"
    );
    let call_end = restriction
        + body[restriction..]
            .find("== 0")
            .expect("the restriction's failure is checked");
    let call = &body[restriction..call_end];
    for flag in [
        "LOAD_LIBRARY_SEARCH_SYSTEM32",
        "LOAD_LIBRARY_SEARCH_APPLICATION_DIR",
        "LOAD_LIBRARY_SEARCH_USER_DIRS",
    ] {
        assert!(call.contains(flag), "the restriction lacks {flag}");
    }

    let installation_check = body
        .find("install_is_protected(")
        .expect("the engine checks the directory it runs from");
    let elevation = body
        .find("current_token_is_elevated(")
        .expect("the engine checks its elevation");
    let logging = body
        .find("init_logging(")
        .expect("the engine starts its log");
    assert!(
        restriction < installation_check && installation_check < elevation,
        "the install check must come after the DLL restriction and before the elevation check"
    );
    let guard = body[..installation_check]
        .rfind("if !cfg!(debug_assertions)")
        .expect("the install check runs only in release builds");
    assert!(
        !body[guard..installation_check].contains('}'),
        "the install check is not the first statement under the release guard"
    );
    let refusal = &body[installation_check..elevation];
    assert!(
        refusal.contains("RootError::WritableInstall") && refusal.contains("EXECUTABLE_DIR_WRITABLE"),
        "a writable install must be refused with EXECUTABLE_DIR_WRITABLE before the elevation check"
    );
    assert!(
        elevation < logging,
        "the elevation check must come after the DLL restriction and before the log"
    );
    let establishment = body
        .find("establish_for(")
        .expect("the engine establishes its protected root");
    let installation = body
        .find("install(")
        .expect("the engine installs its protected root");
    assert!(
        elevation < establishment && establishment < installation && installation < logging,
        "the protected root must be established and installed before the log is opened"
    );
    for later in ["configure(", "default_backend("] {
        if let Some(at) = body.find(later) {
            assert!(restriction < at, "{later} runs before the DLL restriction");
        }
    }

    let sid = body
        .find("let sid = match process_user_sid(args.ui_pid)")
        .expect("the UI's SID is read from its process");
    assert!(
        body.contains("establish_for(&sid)") && sid < establishment,
        "the protected root is established for the SID read from the UI's process"
    );
}

#[test]
fn path_overrides_are_development_only() {
    let sources = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../crates/orion-core/src"
    ));
    let mut files = Vec::new();
    collect_rust_files(sources, &mut files);
    assert!(files.len() > 20, "the walk reaches the crate's sources");

    let mut overrides = 0;
    for file in &files {
        let code = std::fs::read_to_string(file).expect("a source file is readable");
        for line in code.lines() {
            if line.contains("path_override(\"ORION_") {
                overrides += 1;
                assert!(
                    line.contains("cfg!(debug_assertions)"),
                    "{} reads an override outside development builds: {line}",
                    file.display()
                );
            }
            for reader in ["env::var(", "env::var_os("] {
                if let Some(at) = line.find(reader) {
                    assert!(
                        !line[at..].contains("\"ORION_"),
                        "{} reads an ORION_ variable from the environment: {line}",
                        file.display()
                    );
                }
            }
        }
    }
    assert_eq!(overrides, 2, "the configuration and the identity store");
}

/// Every `.rs` file under `directory`, its subdirectories included.
fn collect_rust_files(directory: &Path, found: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(directory).expect("the source directory is readable");
    for entry in entries {
        let path = entry.expect("a directory entry is readable").path();
        if path.is_dir() {
            collect_rust_files(&path, found);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            found.push(path);
        }
    }
}
