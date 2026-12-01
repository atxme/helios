//! Tests of the `--headless` switch and of its session, on a `duplex` pipe.
//!
//! The engine is opened on an ephemeral test vault with the dry-run backend.
//! These tests never install the process-wide sealing or protected root: the
//! binary does that in [`super::run`], once.

use super::*;

use aether::TunnelState;
use orion_core::backend::dryrun::DryRunBackend;
use orion_core::vault::test_root::TestRoot;
use orion_engine::command::{EngineReply, ProfileDraft};
use orion_engine::events::EventQueue;
use orion_engine::serve::Engine;
use orion_engine::wire::{
    limits, read_frame, write_frame, ClientFrame, EngineFrame, Hello, PROTOCOL_VERSION,
};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

/// A well-formed token: 64 hexadecimal digits.
const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
/// Another well-formed token, which the engine must refuse.
const OTHER_TOKEN: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| word.to_string()).collect()
}

fn token() -> SessionToken {
    SessionToken::parse(TOKEN).expect("a well-formed token")
}

fn dry_engine(root: &TestRoot) -> Arc<EngineService> {
    EngineService::open_headless(root, Arc::new(DryRunBackend::default()), None, "0.0.0-test")
        .expect("the engine opens on the test vault")
}

async fn send<W: AsyncWrite + Unpin>(writer: &mut W, frame: &ClientFrame) {
    write_frame(writer, frame, limits::REQUEST_BYTES)
        .await
        .expect("the frame is written");
}

async fn hello<W: AsyncWrite + Unpin>(writer: &mut W, token: &str) {
    send(
        writer,
        &ClientFrame::Hello(Hello {
            protocol_version: PROTOCOL_VERSION,
            token: token.to_string(),
        }),
    )
    .await;
}

/// Sends one request and returns its reply. Events pushed meanwhile are skipped.
async fn call<R, W>(
    reader: &mut BufReader<R>,
    writer: &mut W,
    id: u64,
    command: EngineCommand,
) -> Result<EngineReply, String>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    send(
        writer,
        &ClientFrame::Request {
            id,
            command: Box::new(command),
        },
    )
    .await;
    loop {
        let frame = read_frame::<_, EngineFrame>(reader, limits::REPLY_BYTES)
            .await
            .expect("a readable frame")
            .expect("the engine keeps the channel open");
        if let EngineFrame::Reply {
            id: answered,
            result,
        } = frame
        {
            if answered == id {
                return result.map(|reply| *reply);
            }
        }
    }
}

/// Polls `GetState` until the tunnel reports `Up`, within ten seconds.
async fn wait_until_up<R, W>(reader: &mut BufReader<R>, writer: &mut W)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match call(reader, writer, 900, EngineCommand::GetState).await {
                Ok(EngineReply::State(state)) if state == TunnelState::Up.as_str() => return,
                Ok(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                Err(error) => panic!("GetState failed: {error}"),
            }
        }
    })
    .await
    .expect("the tunnel comes up on the dry-run backend");
}

#[test]
fn parse_without_headless_is_none() {
    assert_eq!(HeadlessArgs::parse(&args(&[])), Ok(None));
    assert_eq!(HeadlessArgs::parse(&args(&["--dry-run"])), Ok(None));
}

#[test]
fn parse_headless_alone_has_defaults() {
    assert_eq!(
        HeadlessArgs::parse(&args(&["--headless"])),
        Ok(Some(HeadlessArgs {
            vault: None,
            dry_run: false,
            log: None,
        }))
    );
}

#[test]
fn parse_reads_dry_run_and_log() {
    let parsed = HeadlessArgs::parse(&args(&["--headless", "--dry-run", "--log", "journal.log"]))
        .expect("valid options")
        .expect("headless is requested");
    assert!(parsed.dry_run);
    assert_eq!(parsed.log.as_deref(), Some(Path::new("journal.log")));
    assert_eq!(parsed.vault, None);
}

#[test]
fn parse_reads_the_vault_pair() {
    let parsed = HeadlessArgs::parse(&args(&[
        "--headless",
        "--vault-dir",
        "vault",
        "--vault-key",
        "key",
    ]))
    .expect("valid options")
    .expect("headless is requested");
    assert_eq!(
        parsed.vault,
        Some((PathBuf::from("vault"), PathBuf::from("key")))
    );
}

#[test]
fn parse_refuses_a_vault_dir_without_its_key() {
    assert!(HeadlessArgs::parse(&args(&["--headless", "--vault-dir", "vault"])).is_err());
}

#[test]
fn parse_refuses_a_vault_key_without_its_dir() {
    assert!(HeadlessArgs::parse(&args(&["--headless", "--vault-key", "key"])).is_err());
}

#[test]
fn parse_refuses_an_unknown_option() {
    assert!(HeadlessArgs::parse(&args(&["--headless", "--bogus"])).is_err());
}

#[test]
fn parse_refuses_an_option_without_its_value() {
    assert!(HeadlessArgs::parse(&args(&["--headless", "--log"])).is_err());
}

#[test]
fn parse_refuses_a_repeated_option() {
    assert!(HeadlessArgs::parse(&args(&["--headless", "--log", "a", "--log", "b"])).is_err());
}

#[tokio::test]
async fn session_answers_get_state() {
    let root = TestRoot::ephemeral().expect("an ephemeral test vault");
    let engine = dry_engine(&root);
    let token = token();
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (server_read, server_write) = tokio::io::split(server);
    let (client_read, mut client_write) = tokio::io::split(client);
    let mut client_read = BufReader::new(client_read);

    let script = async {
        hello(&mut client_write, TOKEN).await;
        let reply = call(
            &mut client_read,
            &mut client_write,
            1,
            EngineCommand::GetState,
        )
        .await;
        assert!(
            matches!(reply, Ok(EngineReply::State(ref state)) if state == "down"),
            "reply: {reply:?}"
        );
        drop(client_write);
        drop(client_read);
    };
    let (code, ()) = tokio::join!(
        run_session(
            server_read,
            server_write,
            &token,
            Arc::clone(&engine),
            std::future::pending(),
        ),
        script
    );
    assert_eq!(code, 0);
}

#[tokio::test]
async fn session_refuses_a_wrong_token() {
    let root = TestRoot::ephemeral().expect("an ephemeral test vault");
    let engine = dry_engine(&root);
    let token = token();
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (server_read, server_write) = tokio::io::split(server);
    let (_client_read, mut client_write) = tokio::io::split(client);

    let script = async {
        hello(&mut client_write, OTHER_TOKEN).await;
    };
    let (code, ()) = tokio::join!(
        run_session(
            server_read,
            server_write,
            &token,
            engine,
            std::future::pending(),
        ),
        script
    );
    assert_eq!(code, HEADLESS_SESSION_BROKEN);
}

#[tokio::test]
async fn session_end_disconnects_and_exits_zero() {
    let root = TestRoot::ephemeral().expect("an ephemeral test vault");
    let engine = dry_engine(&root);
    let token = token();
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (server_read, server_write) = tokio::io::split(server);
    let (client_read, mut client_write) = tokio::io::split(client);
    let mut client_read = BufReader::new(client_read);

    let script = async {
        hello(&mut client_write, TOKEN).await;
        let public_key = match call(
            &mut client_read,
            &mut client_write,
            1,
            EngineCommand::GeneratePrivateKey,
        )
        .await
        {
            Ok(EngineReply::PublicKey(key)) => key,
            other => panic!("unexpected reply: {other:?}"),
        };
        assert!(!public_key.is_empty());
        let draft: ProfileDraft = serde_json::from_value(serde_json::json!({
            "name": "poste",
            "endpoint": "203.0.113.10:51820",
            "peer_public_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
            "allowed_ips": "0.0.0.0/0",
            "persistent_keepalive": 25,
            "useStagedKey": true,
        }))
        .expect("a draft deserialises");
        call(
            &mut client_read,
            &mut client_write,
            2,
            EngineCommand::SaveProfile { draft },
        )
        .await
        .expect("the profile is saved");
        call(
            &mut client_read,
            &mut client_write,
            3,
            EngineCommand::Connect {
                name: Some("poste".into()),
            },
        )
        .await
        .expect("the connection starts");
        wait_until_up(&mut client_read, &mut client_write).await;
        drop(client_write);
        drop(client_read);
    };
    let (code, ()) = tokio::join!(
        run_session(
            server_read,
            server_write,
            &token,
            Arc::clone(&engine),
            std::future::pending(),
        ),
        script
    );
    assert_eq!(code, 0);

    let (queue, _events) = EventQueue::new();
    let state = engine.handle(EngineCommand::GetState, &queue).await;
    assert!(
        matches!(state, Ok(EngineReply::State(ref state)) if state == TunnelState::Down.as_str()),
        "after the session: {state:?}"
    );
}

#[tokio::test]
async fn malformed_frame_exits_non_zero() {
    let root = TestRoot::ephemeral().expect("an ephemeral test vault");
    let engine = dry_engine(&root);
    let token = token();
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (server_read, server_write) = tokio::io::split(server);
    let (_client_read, mut client_write) = tokio::io::split(client);

    let script = async {
        hello(&mut client_write, TOKEN).await;
        client_write
            .write_all(b"{\"frame\":\"nope\"}\n")
            .await
            .expect("the garbage is written");
    };
    let (code, ()) = tokio::join!(
        run_session(
            server_read,
            server_write,
            &token,
            engine,
            std::future::pending(),
        ),
        script
    );
    assert_eq!(code, HEADLESS_SESSION_BROKEN);
}

#[test]
fn the_exit_codes_are_the_documented_ones() {
    assert_eq!(HEADLESS_STARTUP_FAILED, 70);
    assert_eq!(HEADLESS_SESSION_BROKEN, 71);
    assert_eq!(orion_engine::lifecycle::BAD_ARGUMENTS, 2);
}
