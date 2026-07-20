use aya::{maps::RingBuf, programs::TracePoint};
#[rustfmt::skip]
use log::{debug, warn};
use magpi_common::ProcessEvent;
use tokio::signal;

mod storage;
mod detection;

pub mod magpi_proto {
    tonic::include_proto!("magpi");
}

use magpi_proto::{
    agent_signal::SignalType, alert_service_client::AlertServiceClient, command::Type as CommandType,
    command_result::Status as ResultStatus, AgentSignal, AlertMessage, Command, CommandResult,
};

fn agent_id() -> String {
    std::fs::read_to_string("/etc/hostname")
        .unwrap_or_else(|_| "unknown".to_string())
        .trim()
        .to_string()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();

    let agent_id = agent_id();
    let agent_id_for_alerts = agent_id.clone();
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {ret}");
    }

    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/magpi"
    )))?;

    match aya_log::EbpfLogger::init(&mut ebpf) {
        Err(e) => {
            warn!("failed to initialize eBPF logger: {e}");
        }
        Ok(logger) => {
            let mut logger =
                tokio::io::unix::AsyncFd::with_interest(logger, tokio::io::Interest::READABLE)?;
            tokio::task::spawn(async move {
                loop {
                    let mut guard = logger.readable_mut().await.unwrap();
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
        }
    }

    let (tx, rx) = std::sync::mpsc::channel::<ProcessEvent>();
    let tx_ringbuf = tx.clone();

    // Channel carrying alerts from the (sync) writer thread out to the
    // (async) gRPC streaming task.
    let (alert_tx, alert_rx) = std::sync::mpsc::channel::<detection::Alert>();

    let writer_handle = std::thread::spawn(move || {
        let mut conn = storage::init_db("magpi.db").expect("failed to init sqlite db");
        let mut buffer = Vec::with_capacity(100);
        loop {
            match rx.recv_timeout(std::time::Duration::from_millis(200)) {
                Ok(event) => {
                    let (comm, filename) = decode_event_strings(&event);
                    for alert in detection::evaluate(&event, &comm, &filename) {
                        eprintln!(
                            "[ALERT:{}] {} (pid={} comm={})",
                            alert.severity.as_str(), alert.message, alert.pid, alert.comm
                        );
                        if let Err(e) = storage::insert_alert(&conn, &alert) {
                            eprintln!("db alert insert error: {e}");
                        }
                        alert_tx.send(alert).ok();
                    }
                    buffer.push((comm, filename, event));
                    if buffer.len() >= 100 {
                        if let Err(e) = storage::insert_events_batch(&mut conn, &buffer) {
                            eprintln!("db batch insert error: {e}");
                        }
                        buffer.clear();
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if !buffer.is_empty() {
                        if let Err(e) = storage::insert_events_batch(&mut conn, &buffer) {
                            eprintln!("db batch insert error: {e}");
                        }
                        buffer.clear();
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    });

    // Bridge: sync alert_rx -> tokio mpsc channel that tonic can stream from.
    let (grpc_tx, grpc_rx) = tokio::sync::mpsc::channel::<AlertMessage>(100);

    tokio::task::spawn_blocking(move || {
        while let Ok(alert) = alert_rx.recv() {
            let msg = AlertMessage {
                agent_id: agent_id_for_alerts.clone(),
                rule: alert.rule.to_string(),
                severity: alert.severity.as_str().to_string(),
                message: alert.message,
                pid: alert.pid,
                ppid: alert.ppid,
                uid: alert.uid,
                comm: alert.comm,
                filename: alert.filename,
                timestamp_ns: alert.timestamp_ns,
            };
            if grpc_tx.blocking_send(msg).is_err() {
                break;
            }
        }
    });

    // Alert streaming: agent -> server (one-way).
    tokio::spawn(async move {
        match AlertServiceClient::connect("http://127.0.0.1:50051").await {
            Ok(mut client) => {
                let outbound = tokio_stream::wrappers::ReceiverStream::new(grpc_rx);
                if let Err(e) = client.stream_alerts(outbound).await {
                    eprintln!("grpc stream error: {e}");
                }
            }
            Err(e) => eprintln!("failed to connect to alert-server: {e}"),
        }
    });

    // Command channel: server -> agent (bidirectional; agent registers, server pushes commands).
    tokio::spawn(async move {
        match AlertServiceClient::connect("http://127.0.0.1:50051").await {
            Ok(mut client) => {
                let hostname = std::fs::read_to_string("/etc/hostname")
                    .unwrap_or_else(|_| "unknown".to_string())
                    .trim()
                    .to_string();

                let signal = AgentSignal {
                    agent_id: agent_id.clone(),
                    hostname: agent_id.clone(),
                    signal_type: SignalType::Register as i32,
                    timestamp: now_unix(),
                };
                let outbound = tokio_stream::iter(vec![signal]);

                match client.command_channel(outbound).await {
                    Ok(response) => {
                        let mut inbound = response.into_inner();
                        while let Ok(Some(command)) = inbound.message().await {
                            handle_command(&mut client, command, &agent_id).await;
                        }
                    }
                    Err(e) => eprintln!("command_channel error: {e}"),
                }
            }
            Err(e) => eprintln!("failed to connect for command channel: {e}"),
        }
    });

    // Set up the ring buffer reader for ProcessEvent structs.
    let events = RingBuf::try_from(ebpf.take_map("EVENTS").unwrap())?;
    let mut events_fd = tokio::io::unix::AsyncFd::with_interest(events, tokio::io::Interest::READABLE)?;
    tokio::task::spawn(async move {
        loop {
            let mut guard = match events_fd.readable_mut().await {
                Ok(g) => g,
                Err(e) => {
                    warn!("ring buffer poll error: {e}");
                    continue;
                }
            };

            let ring_buf = guard.get_inner_mut();
            while let Some(item) = ring_buf.next() {
                if item.len() == core::mem::size_of::<ProcessEvent>() {
                    let event = unsafe {
                        core::ptr::read_unaligned(item.as_ptr() as *const ProcessEvent)
                    };
                    print_event(&event);
                    tx_ringbuf.send(event).ok();
                } else {
                    warn!("ring buffer item size mismatch: got {} bytes", item.len());
                }
            }

            guard.clear_ready();
        }
    });

    let program: &mut TracePoint = ebpf.program_mut("magpi").unwrap().try_into()?;
    program.load()?;
    program.attach("sched", "sched_process_exec")?;

    let ctrl_c = signal::ctrl_c();
    println!("Waiting for Ctrl-C...");
    ctrl_c.await?;
    drop(tx);

    let _ = writer_handle;

    println!("Exiting...");

    Ok(())
}

async fn handle_command(
    client: &mut AlertServiceClient<tonic::transport::Channel>,
    command: Command,
    agent_id: &str,
) {
    let result = match CommandType::try_from(command.r#type).unwrap_or(CommandType::None) {
        CommandType::KillProcess => {
            if let Some(target) = command.process {
                match kill_process(target.pid) {
                    Ok(_) => CommandResult {
                        command_id: command.command_id.clone(),
                        agent_id: agent_id.to_string(),
                        status: ResultStatus::Success as i32,
                        error: String::new(),
                        completed_at: now_unix(),
                    },
                    Err(e) => CommandResult {
                        command_id: command.command_id.clone(),
                        agent_id: agent_id.to_string(),
                        status: ResultStatus::Failed as i32,
                        error: e.to_string(),
                        completed_at: now_unix(),
                    },
                }
            } else {
                CommandResult {
                    command_id: command.command_id.clone(),
                    agent_id: agent_id.to_string(),
                    status: ResultStatus::Failed as i32,
                    error: "no process target specified".to_string(),
                    completed_at: now_unix(),
                }
            }
        }
        _ => CommandResult {
            command_id: command.command_id.clone(),
            agent_id: agent_id.to_string(),
            status: ResultStatus::Failed as i32,
            error: "unsupported command type".to_string(),
            completed_at: now_unix(),
        },
    };

    if let Err(e) = client.report_command_result(result).await {
        eprintln!("failed to report command result: {e}");
    }
}

fn kill_process(pid: u32) -> std::io::Result<()> {
    let ret = unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    if ret == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn decode_event_strings(event: &ProcessEvent) -> (String, String) {
    let comm_end = event.comm.iter().position(|&b| b == 0).unwrap_or(event.comm.len());
    let comm = core::str::from_utf8(&event.comm[..comm_end])
        .unwrap_or("<invalid utf8>")
        .to_string();

    let filename = core::str::from_utf8(&event.filename[..event.filename_len as usize])
        .unwrap_or("<invalid utf8>")
        .to_string();

    (comm, filename)
}

fn print_event(event: &ProcessEvent) {
    let (comm, filename) = decode_event_strings(event);
    println!(
        "pid={} uid={} gid={} comm={} filename={} ts={} ppid={}",
        event.pid, event.uid, event.gid, comm, filename, event.timestamp_ns, event.ppid
    );
}