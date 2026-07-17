#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_ktime_get_ns, bpf_probe_read_kernel_str_bytes,
    },
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
    EbpfContext,
};
use magpi_common::{process::PATH_LEN, ProcessEvent};

#[allow(
    clippy::all,
    dead_code,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    unsafe_op_in_unsafe_fn
)]
#[rustfmt::skip]
mod vmlinux;

use aya_ebpf::helpers::bpf_probe_read_kernel;
use vmlinux::task_struct;

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[tracepoint]
pub fn magpi(ctx: TracePointContext) -> u32 {
    match try_magpi(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_magpi(ctx: TracePointContext) -> Result<u32, u32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;

    let uid_gid = bpf_get_current_uid_gid();
    let uid = uid_gid as u32;
    let gid = (uid_gid >> 32) as u32;

    let ppid: u32 = unsafe {
        let task = aya_ebpf::helpers::bpf_get_current_task() as *const task_struct;
        let parent_ptr: *const task_struct =
            bpf_probe_read_kernel(&(*task).real_parent as *const *mut task_struct as *const *const task_struct)
                .map_err(|_| 0u32)?;
        bpf_probe_read_kernel(&(*parent_ptr).tgid as *const i32).map_err(|_| 0u32)? as u32
    };

    let timestamp_ns = unsafe { bpf_ktime_get_ns() };

    let mut event = ProcessEvent::new();
    event.pid = pid;
    event.ppid = ppid;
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
    // Read the exec filename via the tracepoint's __data_loc field.
    // offset:8 holds a u32 packed as (len << 16) | data_offset, per the
    // tracepoint format for sched_process_exec on this kernel.
    let data_loc: u32 = unsafe { ctx.read_at(8).map_err(|_| 0u32)? };
    let str_offset = (data_loc & 0xFFFF) as usize;
    let str_len = ((data_loc >> 16) as usize).min(PATH_LEN);

    let read_result = unsafe {
        bpf_probe_read_kernel_str_bytes(
            (ctx.as_ptr() as usize + str_offset) as *const u8,
            &mut event.filename[..str_len],
        )
    };
    if let Ok(bytes) = read_result {
        event.filename_len = bytes.len() as u16;
    }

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
