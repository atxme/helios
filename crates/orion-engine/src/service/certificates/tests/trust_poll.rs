//! The trust requests of §8.1.1 over a long session, on a simulated clock.

use super::super::{follow_gateway_trust, TrustSchedule};
use orion_core::{backend::EventSink, ClientEvent};
use std::sync::Arc;

use aether::certificates::CertificateError;
use orion_core::certificates::TrustError;
use orion_core::trust_update::{TrustRefresh, TrustUpdateError, TrustUpdateOutcome};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};
use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3_600);

const UP: u8 = 0;
const NOT_UP: u8 = 1;
const GONE: u8 = 2;

/// No test asks this often: past it the loop has lost its bound.
const MOST_ASKED: usize = 32;

type Answer = fn() -> Result<TrustUpdateOutcome, TrustUpdateError>;

fn nothing() -> Result<TrustUpdateOutcome, TrustUpdateError> {
    Ok(TrustUpdateOutcome::UpToDate)
}

fn unavailable() -> Result<TrustUpdateOutcome, TrustUpdateError> {
    Err(TrustUpdateError::Status { status: 503 })
}

fn unreachable() -> Result<TrustUpdateOutcome, TrustUpdateError> {
    Err(TrustUpdateError::Transport("no route".into()))
}

fn refused() -> Result<TrustUpdateOutcome, TrustUpdateError> {
    Err(TrustUpdateError::Store(TrustError::Certificate(
        CertificateError::UnauthorizedIssuer,
    )))
}

/// A batch that carried something, such as a gateway revocation.
fn applied() -> Result<TrustUpdateOutcome, TrustUpdateError> {
    Ok(TrustUpdateOutcome::Applied { objects: 1 })
}

/// Only objects already held.
fn replayed() -> Result<TrustUpdateOutcome, TrustUpdateError> {
    Ok(TrustUpdateOutcome::Applied { objects: 0 })
}

/// A session under the production schedule, without its jitter.
struct Session {
    asked: Arc<Mutex<Vec<Instant>>>,
    tunnel: Arc<AtomicU8>,
    /// What the wall clock has gained on the monotonic one: a suspend.
    slept: Arc<AtomicU64>,
    /// Whether this client holds the gateway identity as revoked.
    revoked: Arc<AtomicBool>,
    warnings: mpsc::UnboundedReceiver<ClientEvent>,
    task: tokio::task::JoinHandle<()>,
    start: Instant,
}

impl Session {
    /// `answers` in order; the last one repeats.
    async fn open(answers: Vec<Answer>) -> Self {
        Self::open_dropping(answers, usize::MAX).await
    }

    /// The tunnel drops while the request of rank `dropping`, from zero, is
    /// being answered.
    async fn open_dropping(answers: Vec<Answer>, dropping: usize) -> Self {
        Self::open_with(answers, dropping, false).await
    }

    /// `revoked`: this client holds the gateway identity as revoked.
    async fn open_with(answers: Vec<Answer>, dropping: usize, revoked: bool) -> Self {
        let asked = Arc::new(Mutex::new(Vec::new()));
        let tunnel = Arc::new(AtomicU8::new(UP));
        let slept = Arc::new(AtomicU64::new(0));
        let (sender, warnings) = mpsc::unbounded_channel();
        let sink: EventSink = Arc::new(move |event| {
            if matches!(&event, ClientEvent::Log { level, .. } if level == "warn") {
                let _ = sender.send(event);
            }
        });
        let start = Instant::now();
        let (first_done, first) = oneshot::channel();
        let (record, state, offset) = (asked.clone(), tunnel.clone(), slept.clone());
        let dropped = tunnel.clone();
        let revoked = Arc::new(AtomicBool::new(revoked));
        let held = revoked.clone();
        let task = tokio::spawn(follow_gateway_trust(
            TrustSchedule {
                jitter: Duration::ZERO,
                ..TrustSchedule::default()
            },
            move || {
                let state = state.load(Ordering::SeqCst);
                async move { (state != GONE).then_some(state == UP) }
            },
            move || {
                // A loop that no longer waits never yields to the test: only
                // a panic ends it.
                let so_far = record.lock().unwrap().len();
                assert!(so_far < MOST_ASKED, "asked {so_far} times");
                let mut asked = record.lock().unwrap();
                let answer = answers[asked.len().min(answers.len() - 1)];
                if asked.len() == dropping {
                    dropped.store(NOT_UP, Ordering::SeqCst);
                }
                asked.push(Instant::now());
                let gateway_revoked = held.load(Ordering::SeqCst);
                async move {
                    TrustRefresh {
                        outcome: answer(),
                        gateway_revoked,
                    }
                }
            },
            move || {
                SystemTime::UNIX_EPOCH
                    + (Instant::now() - start)
                    + Duration::from_secs(offset.load(Ordering::SeqCst))
            },
            sink,
            first_done,
        ));
        first.await.expect("the first request");
        Self {
            asked,
            tunnel,
            slept,
            revoked,
            warnings,
            task,
            start,
        }
    }

    /// Lets `time` pass, then what was asked, since the start.
    async fn after(&self, time: Duration) -> Vec<Duration> {
        tokio::time::sleep(time).await;
        self.asked
            .lock()
            .unwrap()
            .iter()
            .map(|at| *at - self.start)
            .collect()
    }

    fn warned(&mut self) -> usize {
        std::iter::from_fn(|| self.warnings.try_recv().ok()).count()
    }
}

#[tokio::test(start_paused = true)]
async fn a_seven_day_session_asks_every_six_hours() {
    let session = Session::open(vec![nothing]).await;

    let asked = session.after(7 * 24 * HOUR + MINUTE / 2).await;

    assert_eq!(asked.len(), 29);
    for (index, at) in asked.iter().enumerate() {
        assert_eq!(*at, 6 * HOUR * u32::try_from(index).unwrap());
    }
}

/// 5, 15 then 60 minutes, then the period, and one warning for the episode.
#[tokio::test(start_paused = true)]
async fn an_unavailable_gateway_is_asked_again_sooner_then_at_the_period() {
    for failure in [unavailable as Answer, unreachable] {
        let answers = vec![
            failure, failure, failure, failure, failure, nothing, failure,
        ];
        let mut session = Session::open(answers).await;

        let asked = session.after(27 * HOUR).await;

        let gaps: Vec<_> = asked.windows(2).map(|pair| pair[1] - pair[0]).collect();
        assert_eq!(
            gaps[..6],
            [
                5 * MINUTE,
                15 * MINUTE,
                60 * MINUTE,
                6 * HOUR,
                6 * HOUR,
                6 * HOUR
            ]
        );
        // The answer ended the episode: the next failure starts another.
        assert_eq!(gaps[6], 5 * MINUTE);
        assert_eq!(session.warned(), 2);
    }
}

fn moved() -> Result<TrustUpdateOutcome, TrustUpdateError> {
    Err(TrustUpdateError::BaseStateMoved)
}

fn moved_at_commit() -> Result<TrustUpdateOutcome, TrustUpdateError> {
    Err(TrustUpdateError::Store(TrustError::Certificate(
        CertificateError::BaseStateMoved,
    )))
}

/// Another writer moved the store during the round trip, a renewal for one:
/// the next request is minutes away, not hours.
#[tokio::test(start_paused = true)]
async fn a_base_state_that_moved_is_asked_again_in_five_minutes() {
    for failure in [moved as Answer, moved_at_commit] {
        let session = Session::open(vec![failure, nothing]).await;

        let asked = session.after(HOUR).await;

        assert_eq!(asked, [Duration::ZERO, 5 * MINUTE]);
    }
}

/// A refused batch comes back at every period: said once.
#[tokio::test(start_paused = true)]
async fn a_refused_batch_is_warned_about_once() {
    let mut session = Session::open(vec![refused]).await;

    let asked = session.after(25 * HOUR).await;

    assert_eq!(asked.len(), 5, "at the period, never sooner");
    assert_eq!(session.warned(), 1);
}

#[tokio::test(start_paused = true)]
async fn nothing_is_asked_while_the_tunnel_is_not_up() {
    let session = Session::open(vec![nothing]).await;
    session.tunnel.store(NOT_UP, Ordering::SeqCst);
    assert_eq!(session.after(20 * HOUR).await.len(), 1);

    session.tunnel.store(UP, Ordering::SeqCst);

    assert_eq!(session.after(2 * MINUTE).await.len(), 2, "overdue: at once");
    assert!(!session.task.is_finished());
}

#[tokio::test(start_paused = true)]
async fn the_loop_ends_with_the_profile() {
    let session = Session::open(vec![nothing]).await;
    session.tunnel.store(GONE, Ordering::SeqCst);

    assert_eq!(session.after(20 * HOUR).await.len(), 1);
    assert!(session.task.is_finished());
}

/// The monotonic clock stands still while the machine sleeps: the wall clock
/// says the request is due, at the first tick after the wake.
#[tokio::test(start_paused = true)]
async fn a_machine_that_slept_asks_soon_after_waking() {
    let session = Session::open(vec![nothing]).await;
    assert_eq!(session.after(HOUR).await.len(), 1);

    session.slept.store(8 * 3_600, Ordering::SeqCst);

    assert_eq!(session.after(MINUTE).await.len(), 2);
}

/// The gateway serves a revocation alone, then the replacement it names, then
/// the revocation again, which changes nothing: three requests in a row.
#[tokio::test(start_paused = true)]
async fn an_applied_batch_is_followed_by_the_next_request_at_once() {
    let session = Session::open(vec![applied, applied, replayed]).await;

    let asked = session.after(7 * HOUR).await;

    assert_eq!(
        asked,
        [Duration::ZERO, Duration::ZERO, Duration::ZERO, 6 * HOUR]
    );
}

/// A gateway whose batches always carry something cannot keep Orion asking:
/// four requests at once, then the period, which allows four more.
#[tokio::test(start_paused = true)]
async fn at_most_four_requests_follow_at_once() {
    let session = Session::open(vec![applied]).await;

    let asked = session.after(7 * HOUR).await;

    assert_eq!(asked[..5], [Duration::ZERO; 5]);
    assert_eq!(asked[5..], [6 * HOUR; 5]);
}

/// A failure after an applied batch is paced as any failure is, and a refusal
/// waits for the period.
#[tokio::test(start_paused = true)]
async fn nothing_follows_a_failure_at_once() {
    let session = Session::open(vec![applied, refused, nothing]).await;
    let asked = session.after(7 * HOUR).await;
    assert_eq!(asked, [Duration::ZERO, Duration::ZERO, 6 * HOUR]);

    let session = Session::open(vec![applied, unavailable, nothing]).await;
    let asked = session.after(HOUR).await;
    assert_eq!(asked, [Duration::ZERO, Duration::ZERO, 5 * MINUTE]);
}

/// Four in a row counts the requests made again after a short retry too.
#[tokio::test(start_paused = true)]
async fn a_short_retry_does_not_renew_the_requests_made_at_once() {
    let answers = vec![
        applied,
        applied,
        applied,
        applied,
        unavailable,
        applied,
        nothing,
    ];
    let session = Session::open(answers).await;

    let asked = session.after(HOUR).await;

    assert_eq!(asked.len(), 6);
    assert_eq!(asked[5], 5 * MINUTE);
}

/// A refusal leaves the next request to the period, which allows four more.
#[tokio::test(start_paused = true)]
async fn a_refusal_renews_the_requests_made_at_once_at_the_period() {
    let answers = vec![applied, applied, applied, refused, applied];
    let session = Session::open(answers).await;

    let asked = session.after(7 * HOUR).await;

    assert_eq!(asked[..4], [Duration::ZERO; 4]);
    assert_eq!(asked[4..], [6 * HOUR; 5]);
}

/// The request after an applied batch waits for the tunnel like any other.
#[tokio::test(start_paused = true)]
async fn nothing_follows_an_applied_batch_while_the_tunnel_is_down() {
    let session = Session::open_dropping(vec![applied, nothing], 0).await;
    assert_eq!(session.after(HOUR).await.len(), 1);

    session.tunnel.store(UP, Ordering::SeqCst);

    assert_eq!(session.after(2 * MINUTE).await.len(), 2);
}

/// A revoked gateway leaves a tunnel that lasts no longer than its PSK: the
/// replacement is asked for every five minutes, whatever was answered, and the
/// period comes back with it.
#[tokio::test(start_paused = true)]
async fn a_client_whose_gateway_is_revoked_asks_every_five_minutes() {
    for answer in [nothing as Answer, replayed, unreachable, refused] {
        let session = Session::open_with(vec![answer], usize::MAX, true).await;

        let asked = session.after(30 * MINUTE + MINUTE / 2).await;

        for (index, at) in asked.iter().enumerate() {
            assert_eq!(*at, 5 * MINUTE * u32::try_from(index).unwrap());
        }
        assert_eq!(asked.len(), 7);
    }

    let session = Session::open_with(vec![nothing], usize::MAX, true).await;
    session.revoked.store(false, Ordering::SeqCst);
    assert_eq!(session.after(5 * HOUR).await.len(), 2);
}
