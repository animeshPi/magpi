pub const COMM_LEN: usize = 16;
pub const PATH_LEN: usize = 264;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProcessEvent {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub timestamp_ns: u64,
    pub comm: [u8; COMM_LEN],
    pub filename: [u8; PATH_LEN],
    pub filename_len: u16,
}

impl ProcessEvent {
    pub fn new() -> Self {
        Self {
            pid: 0,
            ppid: 0,
            uid: 0,
            gid: 0,
            timestamp_ns: 0,
            comm: [0u8; COMM_LEN],
            filename: [0u8; PATH_LEN],
            filename_len: 0,
        }
    }
}

impl Default for ProcessEvent {
    fn default() -> Self {
        Self::new()
    }
}
