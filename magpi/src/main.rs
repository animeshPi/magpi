use aya::{maps::RingBuf, programs::TracePoint};
#[rustfmt::skip]
use log::{debug, warn};
use magpi_common::ProcessEvent;
use tokio::signal;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();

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
    println!("Exiting...");

    Ok(())
}

fn print_event(event: &ProcessEvent) {
    let comm_end = event.comm.iter().position(|&b| b == 0).unwrap_or(event.comm.len());
    let comm = core::str::from_utf8(&event.comm[..comm_end]).unwrap_or("<invalid utf8>");

    println!(
        "pid={} uid={} gid={} comm={} ts={}",
        event.pid, event.uid, event.gid, comm, event.timestamp_ns
    );
}
