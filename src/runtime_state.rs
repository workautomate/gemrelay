use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::clock::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tempfile::NamedTempFile;

use crate::delegate::DelegateReport;

const LEASE: &str = "isolation_lease.json";
const COOLDOWNS: &str = "model_cooldowns.json";
pub const DEFAULT_RETRY_AFTER_SEC: u64 = 600;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ManagedTaskRequest {
    pub isolate: bool,
    pub base_ref: Option<String>,
    pub export_patch_only: bool,
    pub share_cargo_target: bool,
    pub timeout_sec: u64,
    pub worker_pid: Option<u32>,
}

impl Default for ManagedTaskRequest {
    fn default() -> Self {
        Self {
            isolate: false,
            base_ref: None,
            export_patch_only: false,
            share_cargo_target: false,
            timeout_sec: 600,
            worker_pid: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Isolation {
    pub repo_root: PathBuf,
    pub worktree_path: PathBuf,
    pub branch: String,
    pub base: String,
    pub export_patch_only: bool,
    pub cargo_target_dir: Option<PathBuf>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Lease {
    pub task_id: String,
    pub original_root: PathBuf,
    pub active_root: PathBuf,
    pub worker_pid: Option<u32>,
    #[serde(with = "datetime")]
    pub expires_at: DateTime<Utc>,
    #[serde(flatten)]
    pub isolation: Option<Isolation>,
}

impl Lease {
    pub fn orphaned(&self) -> bool {
        match self.worker_pid {
            Some(pid) => !process_alive(pid),
            None => self.expires_at <= Utc::now(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct IsolationResult {
    pub isolation_branch: String,
    pub commit_sha: Option<String>,
    pub diff_stat: String,
    pub merge_command: Option<String>,
    pub patch_path: Option<PathBuf>,
    #[serde(default)]
    pub recovery_path: Option<PathBuf>,
    #[serde(default)]
    pub recovery_sha256: Option<String>,
    #[serde(default)]
    pub delivery_tree: Option<String>,
    #[serde(default)]
    pub delivery_patch_path: Option<PathBuf>,
    #[serde(default)]
    pub artifact_status: Option<String>,
    #[serde(default)]
    pub patch_applicable: bool,
    #[serde(default)]
    pub retained_worktree: Option<PathBuf>,
    #[serde(default)]
    pub preservation_error: Option<String>,
}

/// Separate versioned record keeps historical leases readable.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WorkerHealth {
    pub task_id: String,
    pub process_identity: Option<String>,
    pub heartbeat_unix: u64,
    pub progress_seq: u64,
    pub completed_calls: u64,
    pub progress_unix: u64,
    pub phase: String,
    pub phase_started_unix: u64,
    pub cancellation_unix: Option<u64>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RecoveryDiagnostic {
    pub task_id: Option<String>,
    pub status: String,
    pub reason: String,
    pub attempts: u32,
    pub next_retry_unix: u64,
}
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub struct RuntimeState {
    dir: PathBuf,
    reports: PathBuf,
    hooks: PathBuf,
    cooldown_lock: Mutex<()>,
}

impl RuntimeState {
    pub fn open(parent: &Path, port: u16) -> io::Result<Self> {
        let root = make_directory(&parent.join(".runtime"))?;
        let dir = make_directory(&root.join(port.to_string()))?;
        let reports = make_directory(&dir.join("reports"))?;
        let hooks = make_directory(&dir.join("empty-hooks"))?;
        if hooks.read_dir()?.next().is_some() {
            return Err(io::Error::other(
                "runtime empty-hooks directory must be empty",
            ));
        }
        Ok(Self {
            dir,
            reports,
            hooks,
            cooldown_lock: Mutex::new(()),
        })
    }

    /// Retain all recovery artifacts until explicit operator cleanup. Refuse new
    /// managed tasks at the budget instead of evicting possibly referenced data.
    pub fn ensure_report_capacity(&self) -> io::Result<()> {
        let mut count = 0usize;
        let mut bytes = 0u64;
        let mut directories = vec![self.reports.clone()];
        while let Some(directory) = directories.pop() {
            for entry in fs::read_dir(directory)? {
                let entry = entry?;
                count += 1;
                let metadata = fs::symlink_metadata(entry.path())?;
                if metadata.is_dir() && !metadata.file_type().is_symlink() {
                    directories.push(entry.path());
                } else if metadata.is_file() {
                    bytes = bytes.saturating_add(metadata.len());
                }
                if count >= 4096 || bytes >= 1024 * 1024 * 1024 {
                    return Err(io::Error::other(
                        "resource_limit: report storage reached 4096 entries or 1 GiB; archive unreferenced completed reports before submitting another managed task",
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn worker_health(&self) -> io::Result<Option<WorkerHealth>> {
        read_json(&self.dir.join("worker_health.json"), 64 * 1024)
    }
    pub fn set_worker_health(&self, value: &WorkerHealth) -> io::Result<()> {
        write_json(&self.dir.join("worker_health.json"), value)
    }
    pub fn recovery_diagnostic(&self) -> io::Result<Option<RecoveryDiagnostic>> {
        read_json(&self.dir.join("recovery.json"), 64 * 1024)
    }
    pub fn record_recovery(
        &self,
        task_id: Option<&str>,
        status: &str,
        reason: &str,
    ) -> io::Result<()> {
        let previous = self
            .recovery_diagnostic()?
            .filter(|d| d.task_id.as_deref() == task_id);
        let attempts = previous.map_or(1, |d| d.attempts.saturating_add(1));
        let retry = (2u64.saturating_pow(attempts.min(8))).min(300);
        write_json(
            &self.dir.join("recovery.json"),
            &RecoveryDiagnostic {
                task_id: task_id.map(str::to_owned),
                status: status.to_owned(),
                reason: crate::guard::truncate_utf8(reason, 4096, "..."),
                attempts,
                next_retry_unix: unix_now().saturating_add(retry),
            },
        )
    }
    pub fn clear_recovery(&self) -> io::Result<()> {
        for name in ["worker_health.json", "recovery.json"] {
            match fs::remove_file(self.dir.join(name)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub fn tasks_path(&self) -> PathBuf {
        self.dir.join("tasks.json")
    }

    pub fn hooks(&self) -> &Path {
        &self.hooks
    }

    pub fn reports(&self) -> &Path {
        &self.reports
    }

    pub fn lease(&self) -> io::Result<Option<Lease>> {
        let lease: Option<Lease> = read_json(&self.dir.join(LEASE), 64 * 1024)?;
        if let Some(lease) = &lease {
            validate_task_id(&lease.task_id)?;
            if !lease.original_root.is_absolute() || !lease.active_root.is_absolute() {
                return Err(io::Error::other("invalid isolation lease roots"));
            }
            if let Some(isolation) = &lease.isolation
                && (isolation.branch != format!("gemrelay/{}", lease.task_id)
                    || !isolation.worktree_path.is_absolute()
                    || !isolation.repo_root.is_absolute()
                    || isolation.worktree_path.file_name().and_then(|p| p.to_str())
                        != Some(&lease.task_id)
                    || isolation.worktree_path.starts_with(&isolation.repo_root)
                    || !lease.active_root.starts_with(&isolation.worktree_path))
            {
                return Err(io::Error::other("invalid isolation lease worktree"));
            }
        }
        Ok(lease)
    }

    pub fn set_lease(&self, lease: &Lease) -> io::Result<()> {
        write_json(&self.dir.join(LEASE), lease)
    }

    pub fn clear_lease(&self) -> io::Result<()> {
        self.clear_recovery()?;
        fs::remove_file(self.dir.join(LEASE))
    }

    pub fn full_report_path(&self, id: &str) -> io::Result<PathBuf> {
        validate_task_id(id)?;
        Ok(self.reports.join(format!("{id}.json")))
    }

    pub fn completed_report(&self, id: &str) -> io::Result<Option<DelegateReport>> {
        validate_task_id(id)?;
        read_json(
            &self.reports.join(format!("{id}.compact.json")),
            1024 * 1024,
        )
    }

    pub fn set_completed_report(&self, report: &DelegateReport) -> io::Result<()> {
        validate_task_id(&report.task_id)?;
        write_json(
            &self
                .reports
                .join(format!("{}.compact.json", report.task_id)),
            report,
        )
    }

    pub fn cooldowns(&self) -> io::Result<BTreeMap<String, u64>> {
        let _guard = self.cooldown_lock.lock().expect("cooldown lock");
        let now = Utc::now();
        Ok(self
            .load_cooldowns()?
            .into_iter()
            .filter_map(|(model, until)| {
                let millis = (until - now).num_milliseconds();
                (millis > 0).then(|| (model, (millis as u64).div_ceil(1000)))
            })
            .collect())
    }

    pub fn record_cooldown(&self, model: &str, retry_after_sec: u64) -> io::Result<()> {
        let model = normalize_model(model);
        if model.is_empty() || model.len() > 128 || model.chars().any(char::is_control) {
            return Err(io::Error::other("invalid model name"));
        }
        let _guard = self.cooldown_lock.lock().expect("cooldown lock");
        let now = Utc::now();
        let until = now + TimeDelta::seconds(retry_after_sec.clamp(1, 86400) as i64);
        let mut cooldowns = self.load_cooldowns()?;
        cooldowns.retain(|_, until| *until > now);
        cooldowns
            .entry(model)
            .and_modify(|value| *value = (*value).max(until))
            .or_insert(until);
        let persisted: BTreeMap<_, _> = cooldowns
            .into_iter()
            .map(|(model, until)| (model, until.to_rfc3339()))
            .collect();
        write_json(&self.dir.join(COOLDOWNS), &persisted)
    }

    fn load_cooldowns(&self) -> io::Result<BTreeMap<String, DateTime<Utc>>> {
        let persisted: BTreeMap<String, String> =
            read_json(&self.dir.join(COOLDOWNS), 256 * 1024)?.unwrap_or_default();
        persisted
            .into_iter()
            .map(|(model, until)| Ok((model, until.parse().map_err(io::Error::other)?)))
            .collect()
    }
}

mod datetime {
    use crate::clock::{DateTime, Utc};
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(
        value: &DateTime<Utc>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_rfc3339())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<DateTime<Utc>, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

pub fn normalize_model(model: &str) -> String {
    model
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

pub fn validate_task_id(id: &str) -> io::Result<()> {
    if id.len() < 3
        || id.len() > 80
        || !(id.starts_with("t_") || id.starts_with("task_"))
        || !id.split_once('_').is_some_and(|(_, suffix)| {
            suffix
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || byte == b'_')
        })
    {
        return Err(io::Error::other("invalid task ID"));
    }
    Ok(())
}

pub fn new_managed_id() -> String {
    use std::fmt::Write as _;

    let mut bytes = [0u8; 16];
    rand::fill(&mut bytes);
    let mut id = String::from("t_");
    for byte in bytes {
        write!(id, "{byte:02x}").expect("writing to String");
    }
    id
}

pub fn make_directory(path: &Path) -> io::Result<PathBuf> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_dir() => {
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if metadata.file_attributes() & 0x0400 != 0 {
                    return Err(io::Error::other(
                        "runtime path must not be a link or reparse point",
                    ));
                }
            }
        }
        Ok(_) => {
            return Err(io::Error::other(
                "runtime path must be an ordinary directory",
            ));
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::create_dir_all(path)?,
        Err(error) => return Err(error),
    }
    let canonical = fs::canonicalize(path)?;
    if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        let expected = fs::canonicalize(parent)?.join(name);
        #[cfg(windows)]
        let same_path = canonical
            .to_string_lossy()
            .eq_ignore_ascii_case(&expected.to_string_lossy());
        #[cfg(not(windows))]
        let same_path = canonical == expected;
        if !same_path {
            return Err(io::Error::other(
                "runtime directory resolves through a link",
            ));
        }
    }
    Ok(canonical)
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing runtime directory"))?;
    let mut file = NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    Ok(())
}

pub fn write_json(path: &Path, value: &impl Serialize) -> io::Result<()> {
    write_atomic(path, &serde_json::to_vec_pretty(value)?)
}

fn read_json<T: DeserializeOwned>(path: &Path, limit: usize) -> io::Result<Option<T>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => {}
        Ok(_) => return Err(io::Error::other("runtime record must be a regular file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    }
    read_json_contents(path, limit)
}

fn read_json_contents<T: DeserializeOwned>(path: &Path, limit: usize) -> io::Result<Option<T>> {
    let file = match fs::File::open(path) {
        Ok(file) => file,
        // A concurrent release may remove the lease after the metadata check.
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::other("runtime record exceeds its size limit"));
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(io::Error::from)
}

pub fn worker_may_be_alive(pid: u32, recorded_identity: Option<&str>) -> bool {
    if !process_alive(pid) {
        return false;
    }
    match (recorded_identity, process_identity(pid)) {
        (Some(expected), Some(current)) => expected == current,
        _ => true, // permission or inspection failure is not proof of PID reuse
    }
}

/// Process start identity prevents a recycled PID from owning an old lease.
#[cfg(windows)]
pub fn process_identity(pid: u32) -> Option<String> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, FILETIME},
        System::Threading::{GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    };
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut created: FILETIME = std::mem::zeroed();
        let mut exited: FILETIME = std::mem::zeroed();
        let mut kernel: FILETIME = std::mem::zeroed();
        let mut user: FILETIME = std::mem::zeroed();
        let ok = GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user);
        CloseHandle(handle);
        (ok != 0).then(|| format!("{pid}:{}:{}", created.dwHighDateTime, created.dwLowDateTime))
    }
}
#[cfg(target_os = "linux")]
pub fn process_identity(pid: u32) -> Option<String> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let fields = text.rsplit_once(") ")?.1;
    let started = fields.split_whitespace().nth(19)?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").ok()?;
    Some(format!("{}:{pid}:{started}", boot.trim()))
}
#[cfg(all(unix, not(target_os = "linux")))]
pub fn process_identity(pid: u32) -> Option<String> {
    let output = std::process::Command::new("ps")
        .args(["-p", &pid.to_string(), "-o", "lstart="])
        .env("LC_ALL", "C")
        .output()
        .ok()?;
    let started = String::from_utf8(output.stdout).ok()?;
    (output.status.success() && !started.trim().is_empty())
        .then(|| format!("{pid}:{}", started.trim()))
}

#[cfg(unix)]
pub fn process_alive(pid: u32) -> bool {
    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    pid > 0
        && (unsafe { libc::kill(pid, 0) } == 0
            || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM))
}

#[cfg(windows)]
pub fn process_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    if pid == 0 {
        return false;
    }
    // A process that denies inspection may still own the lease.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return io::Error::last_os_error().kind() == io::ErrorKind::PermissionDenied;
        }
        let mut exit = 0;
        let alive = GetExitCodeProcess(handle, &mut exit) != 0 && exit == 259;
        CloseHandle(handle);
        alive
    }
}

#[cfg(test)]
mod tests {
    use super::{make_directory, read_json, read_json_contents};
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn runtime_record_removed_after_metadata_is_absent() {
        let temp = tempdir().unwrap();
        let record = temp.path().join("lease.json");
        fs::write(&record, b"{}").unwrap();
        assert!(fs::symlink_metadata(&record).unwrap().file_type().is_file());
        fs::remove_file(&record).unwrap();

        // Exercise the open immediately following read_json's metadata check.
        assert_eq!(
            read_json_contents::<serde_json::Value>(&record, 64).unwrap(),
            None
        );
    }

    #[test]
    fn runtime_record_read_still_rejects_invalid_records() {
        let temp = tempdir().unwrap();
        assert!(read_json::<serde_json::Value>(temp.path(), 64).is_err());
        assert!(read_json_contents::<serde_json::Value>(temp.path(), 64).is_err());

        let record = temp.path().join("lease.json");
        fs::write(&record, b"invalid json").unwrap();
        assert!(read_json::<serde_json::Value>(&record, 64).is_err());
        fs::write(&record, b"{}").unwrap();
        assert!(read_json::<serde_json::Value>(&record, 1).is_err());
        assert_eq!(
            read_json::<serde_json::Value>(&record, 64).unwrap(),
            Some(serde_json::json!({}))
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_runtime_directory() {
        let temp = tempdir().unwrap();
        let target = temp.path().join("target");
        let link = temp.path().join("link");
        fs::create_dir(&target).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(make_directory(&link).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn accepts_existing_directory_with_different_input_case() {
        let temp = tempdir().unwrap();
        let actual = temp.path().join("GemRelay");
        fs::create_dir(&actual).unwrap();
        let requested = temp.path().join("gemrelay");
        assert_eq!(
            make_directory(&requested).unwrap(),
            fs::canonicalize(actual).unwrap()
        );
    }

    #[cfg(windows)]
    #[test]
    fn rejects_junction_runtime_directory() {
        let temp = tempdir().unwrap();
        let target = temp.path().join("target");
        let junction = temp.path().join("junction");
        fs::create_dir(&target).unwrap();
        let output = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "mklink /J failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let err = make_directory(&junction).unwrap_err();
        let _ = fs::remove_dir(&junction);
        assert!(
            err.to_string().contains("ordinary directory")
                || err.to_string().contains("reparse point"),
            "{err}"
        );
    }
}

/// Kernel-owned exclusive lock: crashes release ownership without stale lock deletion.
pub struct WorkspaceLock {
    _file: fs::File,
}
impl Drop for WorkspaceLock {
    fn drop(&mut self) {
        // On Unix the lock belongs to the open file description. A child
        // concurrently starting up may still hold an inherited descriptor,
        // so closing our descriptor alone need not release ownership yet.
        if let Err(error) = self._file.unlock() {
            eprintln!("workspace lock release failed: {error}");
        }
    }
}
impl WorkspaceLock {
    pub fn acquire(root: &Path) -> io::Result<Self> {
        use sha2::{Digest, Sha256};
        let canonical = fs::canonicalize(root)?;
        let identity = canonical.to_string_lossy().into_owned();
        #[cfg(windows)]
        let identity = identity.to_lowercase();
        let digest = Sha256::digest(identity.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let directory = std::env::temp_dir().join("gemrelay-workspace-locks");
        make_directory(&directory)?;
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.join(format!("{digest}.lock")))?;
        file.try_lock().map_err(|e| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("workspace already owned by another gateway: {e}"),
            )
        })?;
        Ok(Self { _file: file })
    }
}

/// Kernel-owned exclusive lock preventing two local `--connect-broker` gateways
/// from registering the same `client_id` and repeatedly evicting each other.
pub struct ClientIdLock {
    _file: fs::File,
}

impl Drop for ClientIdLock {
    fn drop(&mut self) {
        if let Err(error) = self._file.unlock() {
            eprintln!("client_id lock release failed: {error}");
        }
    }
}

impl ClientIdLock {
    pub fn acquire(client_id: &str) -> io::Result<Self> {
        use sha2::{Digest, Sha256};
        let normalized = client_id.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "client_id cannot be empty",
            ));
        }
        let digest = Sha256::digest(normalized.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let directory = std::env::temp_dir().join("gemrelay-client-locks");
        make_directory(&directory)?;
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(directory.join(format!("{digest}.lock")))?;
        file.try_lock().map_err(|e| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                format!(
                    "client_id '{client_id}' is already connected by another local gemrelay gateway; stop the other instance or choose a different --client-id ({e})"
                ),
            )
        })?;
        Ok(Self { _file: file })
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::*;
    #[test]
    fn workspace_lock_rejects_second_owner_and_releases() {
        let temp = tempfile::tempdir().unwrap();
        let first = WorkspaceLock::acquire(temp.path()).unwrap();
        assert!(WorkspaceLock::acquire(temp.path()).is_err());
        drop(first);
        assert!(WorkspaceLock::acquire(temp.path()).is_ok());
    }

    #[test]
    fn client_id_lock_prevents_duplicate_local_connection_and_releases() {
        let unique = format!("test-client-{}", std::process::id());
        let first = ClientIdLock::acquire(&unique).unwrap();
        let dup = ClientIdLock::acquire(&unique.to_ascii_uppercase());
        assert!(dup.is_err());
        let other = ClientIdLock::acquire(&format!("{unique}-other")).unwrap();
        drop(first);
        assert!(ClientIdLock::acquire(&unique).is_ok());
        drop(other);
    }
    #[cfg(unix)]
    #[test]
    fn workspace_lock_release_does_not_wait_for_inherited_descriptor() {
        let temp = tempfile::tempdir().unwrap();
        let owner = WorkspaceLock::acquire(temp.path()).unwrap();
        // dup shares the same open file description, as does a descriptor
        // inherited across fork before the child's close-on-exec runs.
        let inherited = owner._file.try_clone().unwrap();
        drop(owner);
        let next = WorkspaceLock::acquire(temp.path()).unwrap();
        drop(inherited);
        assert!(WorkspaceLock::acquire(temp.path()).is_err());
        drop(next);
        assert!(WorkspaceLock::acquire(temp.path()).is_ok());
    }
    #[test]
    fn process_identity_and_recovery_backoff_survive_reopen() {
        assert!(process_identity(std::process::id()).is_some());
        assert_eq!(
            process_identity(std::process::id()),
            process_identity(std::process::id())
        );
        let temp = tempfile::tempdir().unwrap();
        let runtime = RuntimeState::open(temp.path(), 3006).unwrap();
        runtime
            .record_recovery(Some("t_abc"), "blocked", "test failure")
            .unwrap();
        runtime
            .record_recovery(Some("t_abc"), "blocked", "test failure 2")
            .unwrap();
        let reopened = RuntimeState::open(temp.path(), 3006).unwrap();
        let record = reopened.recovery_diagnostic().unwrap().unwrap();
        assert_eq!(record.attempts, 2);
        assert_eq!(record.reason, "test failure 2");
        assert!(record.next_retry_unix >= unix_now());
    }
}
