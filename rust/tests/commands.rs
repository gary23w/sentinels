//! The `garrett` command as a person runs it, on a made-up state folder: what it says.

use garrett::agent::{forget_refused, lower_mode, note_refused, refused_wait, State};
use std::path::{Path, PathBuf};
use std::process::Command;

fn folder(tag: &str) -> PathBuf {
    let folder = std::env::temp_dir().join(format!("garrett-commands-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    folder
}

/// A machine enrolled with a service that allowed it `mode`.
fn enrolled(folder: &Path, mode: &str) {
    let saved = serde_json::json!({"server": "https://sentinel.example", "pin": "", "token": "a".repeat(64), "device_id": "d", "salt": "b".repeat(64), "mode": mode, "fallback": "kill"});
    std::fs::write(folder.join("agent.json"), saved.to_string()).unwrap();
}

fn garrett(folder: &Path, arguments: &[&str]) -> (i32, String) {
    let done = Command::new(env!("CARGO_BIN_EXE_garrett")).arg("--state-dir").arg(folder).args(arguments).env_remove("SENTINEL_MODE").output().unwrap();
    (done.status.code().unwrap_or(-1), String::from_utf8_lossy(&done.stdout).into_owned())
}

/// Tests built for another processor run under an emulator, which cannot start the agent itself (ENOEXEC).
fn cannot_start() -> bool {
    matches!(Command::new(env!("CARGO_BIN_EXE_garrett")).arg("version").output(), Err(error) if error.raw_os_error() == Some(8))
}

#[test]
fn the_mode_a_machines_configuration_asks_for_can_lower_what_its_service_allows_and_never_raise_it() {
    assert_eq!(lower_mode("kill", "pause"), "pause");
    assert_eq!(lower_mode("kill", "report"), "report");
    assert_eq!(lower_mode("kill", "decide"), "decide");
    assert_eq!(lower_mode("kill", "kill"), "kill");
    assert_eq!(lower_mode("pause", "kill"), "pause");
    assert_eq!(lower_mode("report", "decide"), "report");
    assert_eq!(lower_mode("kill", "everything"), "report", "a mode that is not understood is the least");

    if cannot_start() { return; }
    let folder = folder("mode");
    enrolled(&folder, "kill");
    assert_eq!(garrett(&folder, &["status"]), (0, "Enrolled with https://sentinel.example. Mode: kill.\n".to_string()));
    assert_eq!(garrett(&folder, &["status", "--mode", "report"]), (0, "Enrolled with https://sentinel.example. Mode: report (this machine's configuration asks for report; its service allows kill).\n".to_string()));
    enrolled(&folder, "pause");
    assert_eq!(garrett(&folder, &["status", "--mode", "kill"]), (0, "Enrolled with https://sentinel.example. Mode: pause.\n".to_string()));
    let _ = std::fs::remove_dir_all(&folder);
}

#[test]
fn cases_says_where_an_enrolled_machines_cases_are_and_lists_the_ones_it_saw() {
    if cannot_start() { return; }
    let folder = folder("cases");
    assert_eq!(garrett(&folder, &["cases"]), (0, "No cases on this machine yet.\n".to_string()));
    enrolled(&folder, "kill");
    let said = "This machine reports to https://sentinel.example: its cases are judged there (trust, confirm, stop, release).\n";
    assert_eq!(garrett(&folder, &["cases"]), (0, format!("{said}None has been kept on this machine yet.\n")));
    // What the running agent keeps for each case it reports (see `local_line`).
    let case = serde_json::json!({"key": "c".repeat(32), "level": "HOSTILE", "name": "sh", "signals": [{"id": "shell_from_web_server", "points": 4}, {"id": "risky_command_line", "points": 3}],
        "actions": [{"action": "stopped", "programs": 1}], "remotes": [], "cleanup": []});
    let (line, _) = garrett::agent::local_line(&case);
    std::fs::write(folder.join("cases.jsonl"), format!("{line}\n")).unwrap();
    let (code, out) = garrett(&folder, &["cases"]);
    assert_eq!(code, 0);
    assert!(out.starts_with(&format!("{said}The latest ones seen on this machine:\n")), "{out}");
    assert!(out.lines().nth(2).is_some_and(|line| line.contains(&"c".repeat(32)) && line.contains("HOSTILE") && line.contains("[stopped]") && line.ends_with("shell_from_web_server, risky_command_line")), "{out}");
    let _ = std::fs::remove_dir_all(&folder);
}

/// A machine its service removed asks again later and later, not every few seconds: five minutes after the first
/// refusal, twice as long after each one that follows, six hours at most. A new credential starts fresh.
#[test]
fn a_refused_credential_is_asked_about_later_and_later() {
    let folder = folder("refused");
    let state = State::new(folder.to_str());
    let (token, other) = ("a".repeat(64), "c".repeat(64));
    assert_eq!(refused_wait(&state, &token, 1000.0), 0.0, "never refused: no wait");
    note_refused(&state, &token, 1000.0);
    assert_eq!(refused_wait(&state, &token, 1000.0), 300.0);
    assert_eq!(refused_wait(&state, &token, 1020.0), 280.0, "the time already gone counts");
    assert_eq!(refused_wait(&state, &token, 1300.0), 0.0);
    assert_eq!(refused_wait(&state, &token, 900.0), 300.0, "a clock set back does not lengthen the wait");
    assert_eq!(refused_wait(&state, &other, 1000.0), 0.0, "a new credential does not wait");
    let mut at = 1000.0;
    for expected in [600.0, 1200.0, 2400.0, 4800.0, 9600.0, 19200.0, 21600.0, 21600.0] {
        at += 100000.0;
        note_refused(&state, &token, at);
        assert_eq!(refused_wait(&state, &token, at), expected);
    }
    // The note holds no part of the credential itself.
    let note = std::fs::read_to_string(folder.join("refused.json")).unwrap();
    assert!(!note.contains(&token[..16]));
    // Another credential refused starts its own count.
    note_refused(&state, &other, at);
    assert_eq!(refused_wait(&state, &other, at), 300.0);
    assert_eq!(refused_wait(&state, &token, at), 0.0);
    // An accepted report ends the waiting.
    forget_refused(&state);
    assert_eq!(refused_wait(&state, &other, at), 0.0);
    assert!(!folder.join("refused.json").exists());
    forget_refused(&state);
    let path = folder.join("refused.json");
    for broken in ["{".to_string(), "x".repeat(513), note.replace("\"at\"", "\"missing\"")] {
        std::fs::write(&path, broken).unwrap();
        assert_eq!(refused_wait(&state, &token, at), 0.0);
    }
    note_refused(&state, &token, at);
    assert_eq!(refused_wait(&state, &token, at), 300.0);
    state.remove();
    assert!(!path.exists());
    let _ = std::fs::remove_dir_all(&folder);
}
