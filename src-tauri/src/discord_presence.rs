//! Discord Rich Presence (the activity shown in the player's Discord profile).
//!
//! The launcher is the application in Discord (its public Application ID below); the
//! displayed lines are the game-server name and address. Everything is local IPC:
//! no bot, token, network connection or player credentials are involved. If Discord
//! is closed or rejects the connection, the launcher keeps working and retries in
//! the background.

use discord_rich_presence::{activity, DiscordIpc, DiscordIpcClient};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
        OnceLock,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Public Application ID of the Discord application named "Gorizont Launcher".
pub const APPLICATION_ID: &str = "1585237345676820542";
const SERVER_NAME: &str = "Gorizont";
const REFRESH_EVERY: Duration = Duration::from_secs(30);
const RETRY_EVERY: Duration = Duration::from_secs(5);

static GAME_RUNNING: AtomicBool = AtomicBool::new(false);
static WAKE: OnceLock<Sender<()>> = OnceLock::new();
static STARTED: AtomicBool = AtomicBool::new(false);

fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// The Rich Presence payload for the two states. Kept separate from IPC so the exact
/// text can be tested without a running Discord.
fn activity_payload(game_running: bool, server_address: &str, since_ms: i64) -> activity::Activity<'static> {
    let address = server_address.trim();
    let details = if game_running { format!("Играет на сервере {SERVER_NAME}") } else { "В лаунчере".to_string() };
    let state = if address.is_empty() { format!("Сервер: {SERVER_NAME}") } else if game_running { address.to_string() } else { format!("Сервер: {SERVER_NAME} · {address}") };
    activity::Activity::new()
        .details(details)
        .state(state)
        .timestamps(activity::Timestamps::new().start(since_ms))
}

/// Starts the background worker once. `server_address` is the public host and port the
/// game connects to (for example `mc.gorizont.fun:20054`).
pub fn start(server_address: String) {
    if STARTED.swap(true, Ordering::SeqCst) { return; }
    let (tx, rx) = mpsc::channel::<()>();
    let _ = WAKE.set(tx);
    let spawned = thread::Builder::new().name("discord-presence".into()).spawn(move || worker(rx, server_address));
    if let Err(e) = spawned {
        eprintln!("[DISCORD] could not start Rich Presence thread: {e}");
        STARTED.store(false, Ordering::SeqCst);
    }
}

/// Called by launch_minecraft: switches the Discord activity to the server while the
/// game process runs and back to the launcher when it exits (normally or by a crash).
pub fn set_game_running(running: bool) {
    GAME_RUNNING.store(running, Ordering::SeqCst);
    if let Some(tx) = WAKE.get() { let _ = tx.send(()); }
}

fn worker(rx: Receiver<()>, server_address: String) {
    let mut client: Option<DiscordIpcClient> = None;
    let mut applied: Option<bool> = None;
    let mut last_refresh = Instant::now();
    let mut last_wanted = false;
    let mut since_ms = now_ms();
    let mut connection_error_logged = false;
    loop {
        let wanted = GAME_RUNNING.load(Ordering::SeqCst);
        if wanted != last_wanted {
            last_wanted = wanted;
            since_ms = now_ms(); // time spent on the server / in the launcher, not on the Discord connection
        }
        if client.is_none() {
            let mut candidate = DiscordIpcClient::new(APPLICATION_ID);
            match candidate.connect() {
                Ok(()) => {
                    eprintln!("[DISCORD] connected to local Discord IPC");
                    connection_error_logged = false;
                    client = Some(candidate);
                    applied = None;
                }
                Err(e) => {
                    if !connection_error_logged { eprintln!("[DISCORD] Discord is not reachable ({e}); retrying in background"); connection_error_logged = true; }
                    let _ = rx.recv_timeout(RETRY_EVERY);
                    continue;
                }
            }
        }
        // Re-send periodically and drain Discord's reply: this keeps the activity alive and notices
        // when Discord was closed/restarted without needing any event from the UI.
        if applied != Some(wanted) || last_refresh.elapsed() >= REFRESH_EVERY {
            let activity = activity_payload(wanted, &server_address, since_ms);
            let sent = match client.as_mut().expect("connected client").set_activity(activity) {
                Ok(()) => client.as_mut().expect("connected client").recv().map(|_| ()),
                Err(e) => Err(e),
            };
            match sent {
                Ok(()) => {
                    if applied != Some(wanted) { eprintln!("[DISCORD] activity updated: game_running={wanted}"); }
                    applied = Some(wanted);
                    last_refresh = Instant::now();
                }
                Err(e) => {
                    eprintln!("[DISCORD] connection lost ({e}); reconnecting");
                    client = None;
                    applied = None;
                    let _ = rx.recv_timeout(Duration::from_millis(500));
                    continue;
                }
            }
        }
        let _ = rx.recv_timeout(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn playing_activity_names_the_server_and_address() {
        let value = serde_json::to_value(activity_payload(true, "mc.gorizont.fun:20054", 1_790_000_000_000)).unwrap();
        assert_eq!(value["details"], "Играет на сервере Gorizont");
        assert_eq!(value["state"], "mc.gorizont.fun:20054");
        assert_eq!(value["timestamps"]["start"], 1_790_000_000_000i64);
        assert!(value.get("assets").is_none());
    }

    #[test]
    fn idle_activity_still_shows_the_server() {
        let value = serde_json::to_value(activity_payload(false, "mc.gorizont.fun:20054", 42)).unwrap();
        assert_eq!(value["details"], "В лаунчере");
        assert_eq!(value["state"], "Сервер: Gorizont · mc.gorizont.fun:20054");
        assert_eq!(value["timestamps"]["start"], 42);
        let no_address = serde_json::to_value(activity_payload(true, "  ", 42)).unwrap();
        assert_eq!(no_address["state"], "Сервер: Gorizont");
    }

    #[test]
    fn application_id_is_the_public_gorizont_app() {
        assert_eq!(APPLICATION_ID, "1585237345676820542");
        assert!(APPLICATION_ID.chars().all(|c| c.is_ascii_digit()));
    }

    /// Manual smoke test against the Discord running on this PC. It briefly shows the activity
    /// on the developer's own profile and clears it before returning.
    #[test]
    #[ignore]
    fn live_discord_accepts_the_activity() {
        let mut client = DiscordIpcClient::new(APPLICATION_ID);
        client.connect().expect("local Discord IPC must be available for this smoke test");
        client.set_activity(activity_payload(true, "mc.gorizont.fun:20054", now_ms())).expect("send activity");
        let (_opcode, reply) = client.recv().expect("Discord must answer SET_ACTIVITY");
        assert_ne!(reply.get("evt").and_then(|v| v.as_str()), Some("ERROR"), "Discord rejected activity: {reply}");
        client.clear_activity().expect("clear activity");
        let _ = client.recv();
        let _ = client.close();
    }
}
