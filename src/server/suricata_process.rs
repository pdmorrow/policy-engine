// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Peter Morrow <pdmorrow@gmail.com>

//! Runs Suricata as a child process of the engine, for systems without systemd
//! (containers).  Takes the place of the suricata.service unit and its
//! policy-engine drop-in: starts and stops the process, starts it again if it
//! dies, and updates its ruleset daily.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result};
use log::{info, warn};

use super::suricata_runtime::{DefaultSuricataRuntime, SuricataRuntime};

/// Wait before starting Suricata again after it died, as `RestartSec` does in
/// the systemd drop-in.
const RESTART_DELAY: Duration = Duration::from_secs(5);
/// How long Suricata gets to shut down before it is killed. It ignores SIGTERM
/// while it loads its rules, and has nothing to save. Well below the 10 s after
/// which `docker stop` kills the engine itself.
const STOP_TIMEOUT: Duration = Duration::from_secs(3);
/// Age at which the ruleset is updated.
const RULESET_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
/// How often to look at the ruleset's age, and so how soon a failed update is
/// tried again.
const UPDATE_CHECK_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Whether systemd is the init system, as `sd_booted(3)` determines it.
pub fn systemd_is_running() -> bool {
    Path::new("/run/systemd/system").is_dir()
}

/// Commands and timing, replaced in tests.
#[derive(Debug, Clone)]
struct Settings {
    suricata: PathBuf,
    suricata_update: PathBuf,
    restart_delay: Duration,
    stop_timeout: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            suricata: "suricata".into(),
            suricata_update: "suricata-update".into(),
            restart_delay: RESTART_DELAY,
            stop_timeout: STOP_TIMEOUT,
        }
    }
}

#[derive(Default)]
struct State {
    /// Whether Suricata should be running.
    wanted: bool,
    child: Option<Child>,
    /// When Suricata was found dead, while it should be running.
    died_at: Option<Instant>,
    /// Interface to capture on.
    iface: Option<String>,
    /// Whether the ruleset should be kept up to date.
    updates: bool,
    /// The runtime has been dropped.
    closing: bool,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    /// Wakes the background threads when `updates` or `closing` changes.
    changed: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Sleep until `timeout` has passed or `changed` is signalled.
    fn wait<'a>(&self, guard: MutexGuard<'a, State>, timeout: Duration) -> MutexGuard<'a, State> {
        match self.changed.wait_timeout(guard, timeout) {
            Ok((guard, _)) => guard,
            Err(e) => e.into_inner().0,
        }
    }
}

/// [`SuricataRuntime`] that runs Suricata as a child process.
pub struct ProcessSuricataRuntime {
    /// Writes the config, and answers what doesn't depend on the service.
    files: DefaultSuricataRuntime,
    settings: Settings,
    shared: Arc<Shared>,
}

impl ProcessSuricataRuntime {
    pub fn new() -> Self {
        Self::with_settings(DefaultSuricataRuntime::new(), Settings::default())
    }

    fn with_settings(files: DefaultSuricataRuntime, settings: Settings) -> Self {
        let shared = Arc::new(Shared::default());
        let runtime = Self {
            files,
            settings,
            shared,
        };
        runtime.spawn_supervisor();
        runtime.spawn_updater();
        runtime
    }

    /// Start a thread that starts Suricata again when it dies.
    fn spawn_supervisor(&self) {
        let shared = self.shared.clone();
        let settings = self.settings.clone();
        let config = self.files.config_path();
        std::thread::spawn(move || {
            let mut state = shared.lock();
            while !state.closing {
                if state.wanted {
                    supervise(&mut state, &settings, &config);
                }
                state = shared.wait(
                    state,
                    Duration::from_millis(500).min(settings.restart_delay),
                );
            }
        });
    }

    /// Start a thread that updates the ruleset when it is a day old.
    fn spawn_updater(&self) {
        let shared = self.shared.clone();
        let command = self.settings.suricata_update.clone();
        let ruleset = self.files.ruleset_path();
        let reload = ReloadHandle(self.shared.clone());
        std::thread::spawn(move || {
            let mut state = shared.lock();
            while !state.closing {
                if state.updates && is_outdated(&ruleset) {
                    // Takes a while: don't hold up starting and stopping.
                    drop(state);
                    update_ruleset(&command, &reload);
                    state = shared.lock();
                    if state.closing {
                        break;
                    }
                }
                state = shared.wait(state, UPDATE_CHECK_INTERVAL);
            }
        });
    }
}

impl Default for ProcessSuricataRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ProcessSuricataRuntime {
    fn drop(&mut self) {
        let mut state = self.shared.lock();
        state.closing = true;
        state.wanted = false;
        stop_child(&mut state, self.settings.stop_timeout);
        self.shared.changed.notify_all();
    }
}

/// Whether the ruleset is missing or older than a day.
fn is_outdated(ruleset: &Path) -> bool {
    let modified = std::fs::metadata(ruleset).and_then(|m| m.modified());
    match modified {
        // An error from elapsed() means it is newer than the clock says.
        Ok(at) => SystemTime::now()
            .duration_since(at)
            .is_ok_and(|age| age > RULESET_MAX_AGE),
        Err(_) => true,
    }
}

fn update_ruleset(command: &Path, reload: &ReloadHandle) {
    info!("Updating the Suricata ruleset");
    match Command::new(command).stdin(Stdio::null()).output() {
        Ok(o) if o.status.success() => {
            info!("Suricata ruleset updated");
            if let Err(e) = reload.signal() {
                warn!("Failed to load the updated Suricata ruleset: {:#}", e);
            }
        }
        Ok(o) => warn!(
            "suricata-update failed ({}): {}",
            o.status,
            String::from_utf8_lossy(&o.stderr).trim()
        ),
        Err(e) => warn!("Failed to run suricata-update: {}", e),
    }
}

/// Tells a running Suricata to load its rules again.
struct ReloadHandle(Arc<Shared>);

impl ReloadHandle {
    /// Returns whether Suricata is running.
    fn signal(&self) -> Result<bool> {
        let mut state = self.0.lock();
        match running_child(&mut state) {
            Some(child) => {
                send_signal(child, libc::SIGUSR2)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

fn send_signal(child: &Child, signal: i32) -> Result<()> {
    // The child has not been waited for, so its PID can't have been reused.
    if unsafe { libc::kill(child.id() as i32, signal) } != 0 {
        return Err(std::io::Error::last_os_error()).context("Failed to signal Suricata");
    }
    Ok(())
}

/// How the child exited, or `None` if it is still running.
fn exit_status(child: &mut Child) -> Option<ExitStatus> {
    child.try_wait().ok().flatten()
}

fn running_child(state: &mut State) -> Option<&mut Child> {
    let child = state.child.as_mut()?;
    exit_status(child).is_none().then_some(child)
}

/// Note when Suricata died, and start it again after the delay.
fn supervise(state: &mut State, settings: &Settings, config: &Path) {
    if let Some(status) = state.child.as_mut().and_then(exit_status) {
        warn!(
            "Suricata exited ({}), starting it again in {:?}",
            status, settings.restart_delay
        );
        state.child = None;
        state.died_at = Some(Instant::now());
    }
    let due = state
        .died_at
        .is_some_and(|at| at.elapsed() >= settings.restart_delay);
    if state.child.is_none() && due {
        if let Err(e) = start_child(state, settings, config) {
            warn!("Failed to start Suricata again: {:#}", e);
            state.died_at = Some(Instant::now());
        }
    }
}

fn start_child(state: &mut State, settings: &Settings, config: &Path) -> Result<()> {
    let iface = state
        .iface
        .clone()
        .context("Suricata has not been configured")?;
    let child = Command::new(&settings.suricata)
        .arg("-c")
        .arg(config)
        .arg(format!("--af-packet={}", iface))
        // The generated config logs to syslog, which a container doesn't have.
        .args(["--set", "logging.outputs.0.console.enabled=yes"])
        .stdin(Stdio::null())
        .spawn()
        .with_context(|| format!("Failed to run {}", settings.suricata.display()))?;
    info!("Started Suricata (PID {}) on {}", child.id(), iface);
    state.child = Some(child);
    state.died_at = None;
    Ok(())
}

fn stop_child(state: &mut State, timeout: Duration) {
    state.died_at = None;
    let Some(mut child) = state.child.take() else {
        return;
    };
    if exit_status(&mut child).is_some() {
        return;
    }
    if let Err(e) = send_signal(&child, libc::SIGTERM) {
        warn!("{:#}", e);
    }
    let deadline = Instant::now() + timeout;
    while exit_status(&mut child).is_none() {
        if Instant::now() >= deadline {
            warn!("Suricata did not stop in {:?}, killing it", timeout);
            let _ = child.kill();
            let _ = child.wait();
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    info!("Stopped Suricata");
}

impl SuricataRuntime for ProcessSuricataRuntime {
    fn is_running(&self) -> bool {
        running_child(&mut self.shared.lock()).is_some()
    }

    fn start(&self) -> Result<()> {
        let mut state = self.shared.lock();
        state.wanted = true;
        if running_child(&mut state).is_some() {
            return Ok(());
        }
        let result = start_child(&mut state, &self.settings, &self.files.config_path());
        if result.is_err() {
            // Leave it to the supervisor to try again.
            state.child = None;
            state.died_at = Some(Instant::now());
        }
        result
    }

    fn stop(&self) -> Result<()> {
        let mut state = self.shared.lock();
        state.wanted = false;
        stop_child(&mut state, self.settings.stop_timeout);
        Ok(())
    }

    fn write_systemd_env(&self, iface: &str) -> Result<()> {
        self.files.write_config(iface)?;
        self.shared.lock().iface = Some(iface.to_string());
        Ok(())
    }

    fn remove_systemd_env(&self) -> Result<()> {
        // There is no unit to restore.
        Ok(())
    }

    fn restart_service(&self) -> Result<()> {
        stop_child(&mut self.shared.lock(), self.settings.stop_timeout);
        self.start()
    }

    fn get_pid(&self) -> Option<u32> {
        running_child(&mut self.shared.lock()).map(|c| c.id())
    }

    fn get_version(&self) -> Option<String> {
        self.files.get_version()
    }

    fn get_ruleset_version(&self) -> Option<String> {
        self.files.get_ruleset_version()
    }

    fn reload_rules(&self, _cmd_socket: &Path) -> Result<()> {
        if ReloadHandle(self.shared.clone()).signal()? {
            info!("Told Suricata to load its rules again");
        } else {
            info!("Suricata is not running; rules on disk will be loaded on next start");
        }
        Ok(())
    }

    fn enable_update_timer(&self) -> Result<()> {
        self.shared.lock().updates = true;
        self.shared.changed.notify_all();
        Ok(())
    }

    fn disable_update_timer(&self) -> Result<()> {
        self.shared.lock().updates = false;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        dir: PathBuf,
        runtime: ProcessSuricataRuntime,
    }

    impl Fixture {
        /// Runs `suricata` (a shell script body) in place of Suricata.  Each
        /// start adds its arguments as a line to the file `starts`.
        fn new(name: &str, suricata: &str) -> Self {
            let dir =
                std::env::temp_dir().join(format!("pe-suricata-{}-{}", name, std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let script = |name: &str, body: &str| {
                let path = dir.join(name);
                let text = format!("#!/bin/sh\ncd {}\n{}\n", dir.display(), body);
                // Written by another process: if this one had the file open for
                // writing while another test starts a process, that process would
                // inherit it, and running the script would fail (ETXTBSY).
                let status = Command::new("sh")
                    .args(["-c", "printf %s \"$1\" > \"$2\" && chmod 755 \"$2\"", "sh"])
                    .arg(text)
                    .arg(&path)
                    .status()
                    .unwrap();
                assert!(status.success());
                path
            };
            let settings = Settings {
                suricata: script("suricata", &format!("echo \"$@\" >> starts\n{}", suricata)),
                suricata_update: script("suricata-update", "echo updated >> updates"),
                restart_delay: Duration::from_millis(50),
                stop_timeout: Duration::from_millis(500),
            };
            let files = DefaultSuricataRuntime::new_with_root(&dir);
            let runtime = ProcessSuricataRuntime::with_settings(files, settings);
            Self { dir, runtime }
        }

        fn lines(&self, file: &str) -> usize {
            std::fs::read_to_string(self.dir.join(file)).map_or(0, |s| s.lines().count())
        }

        fn wait_for(&self, what: &str, condition: impl Fn(&Self) -> bool) {
            for _ in 0..200 {
                if condition(self) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            panic!("timed out waiting for: {}", what);
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = self.runtime.stop();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn alive(pid: u32) -> bool {
        unsafe { libc::kill(pid as i32, 0) == 0 }
    }

    #[test]
    fn starts_with_the_generated_config_and_stops() {
        let f = Fixture::new("start", "exec sleep 60");
        assert!(f.runtime.start().is_err(), "started without a config");
        let _ = f.runtime.stop();
        f.runtime.write_systemd_env("pe-inspect1").unwrap();
        f.runtime.restart_service().unwrap();
        f.wait_for("start", |f| f.lines("starts") == 1);
        let args = std::fs::read_to_string(f.dir.join("starts")).unwrap();
        assert!(args.contains("etc/suricata/policy-engine.yaml"), "{args}");
        assert!(args.contains("--af-packet=pe-inspect1"), "{args}");
        assert!(f.dir.join("etc/suricata/policy-engine.yaml").exists());

        let pid = f.runtime.get_pid().unwrap();
        assert!(f.runtime.is_running() && alive(pid));
        f.runtime.stop().unwrap();
        assert!(!f.runtime.is_running() && !alive(pid));
        assert_eq!(f.runtime.get_pid(), None);
    }

    #[test]
    fn started_again_after_it_dies_but_not_after_stop() {
        let f = Fixture::new("restart", "exec sleep 60");
        f.runtime.write_systemd_env("pe-inspect1").unwrap();
        f.runtime.start().unwrap();
        let pid = f.runtime.get_pid().unwrap();
        f.wait_for("start", |f| f.lines("starts") == 1);
        unsafe { libc::kill(pid as i32, libc::SIGKILL) };
        f.wait_for("second start", |f| {
            f.lines("starts") == 2 && f.runtime.is_running()
        });
        f.runtime.stop().unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert!(!f.runtime.is_running());
        assert_eq!(f.lines("starts"), 2);
    }

    #[test]
    fn killed_if_it_does_not_stop() {
        let f = Fixture::new("kill", "trap '' TERM\nwhile :; do sleep 0.1; done");
        f.runtime.write_systemd_env("pe-inspect1").unwrap();
        f.runtime.start().unwrap();
        f.wait_for("start", |f| f.lines("starts") == 1);
        let pid = f.runtime.get_pid().unwrap();
        // Let the shell set its trap
        std::thread::sleep(Duration::from_millis(100));
        f.runtime.stop().unwrap();
        assert!(!alive(pid));
    }

    #[test]
    fn reload_signals_the_process() {
        let f = Fixture::new(
            "reload",
            "trap 'echo reload >> reloads' USR2\necho ready > ready\nwhile :; do sleep 0.05; done",
        );
        // Not running: nothing to do, and not an error
        f.runtime.reload_rules(Path::new("/nonexistent")).unwrap();
        f.runtime.write_systemd_env("pe-inspect1").unwrap();
        f.runtime.start().unwrap();
        f.wait_for("ready", |f| f.lines("ready") == 1);
        f.runtime.reload_rules(Path::new("/nonexistent")).unwrap();
        f.wait_for("reload", |f| f.lines("reloads") == 1);
    }

    #[test]
    fn updates_only_an_outdated_ruleset() {
        let f = Fixture::new("update", "exec sleep 60");
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(f.lines("updates"), 0, "updated without being asked");
        f.runtime.enable_update_timer().unwrap();
        f.wait_for("update", |f| f.lines("updates") == 1);

        let rules = f.dir.join("ruleset");
        assert!(is_outdated(&rules));
        std::fs::write(&rules, "").unwrap();
        assert!(!is_outdated(&rules));
        let old = SystemTime::now() - RULESET_MAX_AGE - Duration::from_secs(1);
        let file = std::fs::File::options().write(true).open(&rules).unwrap();
        file.set_modified(old).unwrap();
        assert!(is_outdated(&rules));
    }
}
