use magpi_common::ProcessEvent;

#[derive(Debug, Clone)]
pub struct Alert {
    pub rule: &'static str,
    pub severity: Severity,
    pub message: String,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub comm: String,
    pub filename: String,
    pub timestamp_ns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
        }
    }
}

const SUSPICIOUS_BINARIES: &[&str] = &["nc", "ncat", "socat", "telnet"];
const WRITABLE_DIRS: &[&str] = &["/tmp/", "/dev/shm/", "/var/tmp/"];
const SYSTEM_DIRS: &[&str] = &["/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/"];

pub fn evaluate(event: &ProcessEvent, comm: &str, filename: &str) -> Vec<Alert> {
    let mut alerts = Vec::new();

    let base = |rule, severity, message: String| Alert {
        rule,
        severity,
        message,
        pid: event.pid,
        ppid: event.ppid,
        uid: event.uid,
        comm: comm.to_string(),
        filename: filename.to_string(),
        timestamp_ns: event.timestamp_ns,
    };

    if WRITABLE_DIRS.iter().any(|dir| filename.starts_with(dir)) {
        alerts.push(base(
            "exec_from_writable_dir",
            Severity::Medium,
            format!("Process executed from writable directory: {filename}"),
        ));
    }

    if filename.ends_with(" (deleted)") {
        alerts.push(base(
            "exec_deleted_binary",
            Severity::High,
            format!("Process executing from a deleted binary path: {filename}"),
        ));
    }

    if SUSPICIOUS_BINARIES.contains(&comm) {
        alerts.push(base(
            "known_suspicious_binary",
            Severity::Medium,
            format!("Known suspicious binary executed: {comm}"),
        ));
    }

    if event.uid == 0 && !SYSTEM_DIRS.iter().any(|dir| filename.starts_with(dir)) {
        alerts.push(base(
            "privilege_anomaly",
            Severity::High,
            format!("Root-owned process executing from non-standard path: {filename}"),
        ));
    }

    alerts
}
