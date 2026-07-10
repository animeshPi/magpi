#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns},
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
};
use magpi_common::ProcessEvent;

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[tracepoint]
pub fn magpi(ctx: TracePointContext) -> u32 {
    match try_magpi(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_magpi(_ctx: TracePointContext) -> Result<u32, u32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;

    let uid_gid = bpf_get_current_uid_gid();
    let uid = uid_gid as u32;
    let gid = (uid_gid >> 32) as u32;

    let timestamp_ns = unsafe { bpf_ktime_get_ns() };

    let mut event = ProcessEvent::new();
    event.pid = pid;
    event.uid = uid;
    event.gid = gid;
    event.timestamp_ns = timestamp_ns;

    if let Ok(comm) = bpf_get_current_comm() {
        event.comm = comm;
    }

    // TODO (milestone 3b): populate ppid and filename.
    // ppid requires walking task_struct->real_parent, and filename requires
    // reading the tracepoint's __data_loc field or task->mm->exe_file — both
    // need more setup than the basic helpers used here. Coming back to this
    // once the basic pipeline (kernel -> ring buffer -> agent) is confirmed working.

    match EVENTS.reserve::<ProcessEvent>(0) {
        Some(mut entry) => {
            entry.write(event);
            entry.submit(0);
        }
        None => return Err(0),
    }

    Ok(0)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
