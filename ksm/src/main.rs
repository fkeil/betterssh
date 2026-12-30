//! `bssh-ksm`: what bssh asks Keeper Secrets Manager with, over Keeper's official SDK. bssh starts it for one question and hands that over on stdin,
//! with everything that it needs. The answer comes on stdout. Nothing goes to a file, and nothing is ever said on stderr.
//! See docs/vaults.md section 2.

mod config;
mod frame;
mod quiet;
mod wire;
mod work;

use serde_json::{Value, json};
use std::sync::Mutex;
use std::time::Duration;

#[global_allocator]
static MEMORY: quiet::Wiping = quiet::Wiping;

/// Whoever has it may answer, and nobody gives it back.
static TURN: Mutex<bool> = Mutex::new(false);

fn say(answer: &Value) -> ! {
    let mut done = TURN.lock().unwrap_or_else(|e| e.into_inner());
    if *done {
        // The other one is about to end the process.
        std::thread::park();
    }
    *done = true;
    let mut text = answer.to_string();
    if text.len() > frame::MOST_ANSWER {
        text = json!({"ok": false, "why": "long"}).to_string();
    }
    let good = frame::write(&mut std::io::stdout().lock(), text.as_bytes()).is_ok();
    drop(text);
    std::process::exit(if good { 0 } else { 1 })
}

fn main() {
    quiet::begin();
    if std::env::args_os().len() > 1 {
        println!("bssh-ksm {}: bssh starts this program when it needs Keeper Secrets Manager. There is nothing to start by hand.", env!("CARGO_PKG_VERSION"));
        std::process::exit(2);
    }
    let Some(asked) = frame::read(&mut std::io::stdin().lock()) else { std::process::exit(2) };
    let r = std::panic::catch_unwind(|| {
        let all: Value = serde_json::from_slice(&asked).ok()?;
        drop(asked);
        let ms = all.get("ms").and_then(Value::as_u64)?.clamp(100, 180_000);
        std::thread::Builder::new()
            .spawn(move || {
                std::thread::sleep(Duration::from_millis(ms));
                say(&json!({"ok": false, "why": "timeout"}))
            })
            .ok()?;
        let test = match all.get("test") {
            None => None,
            Some(t) => Some(config::Test::read(t)?),
        };
        Some(work::answer(all.get("ask")?, test.as_ref()))
    });
    say(&r.ok().flatten().unwrap_or(json!({"ok": false, "why": "internal"})))
}
