//! Linux `fanotify` Real-Time File Open & Execution Permission Interceptor.
//! Uses `FAN_CLASS_CONTENT` + `FAN_OPEN_EXEC_PERM` / `FAN_OPEN_PERM` to synchronously
//! allow (`FAN_ALLOW`) or block (`FAN_DENY`) file access in the Linux kernel before
//! the calling process receives the file descriptor.

use anyhow::{anyhow, Result};
use std::ffi::CString;
use std::fs;
use std::os::unix::io::RawFd;
use std::path::{Path, PathBuf};
use tracing::{info, warn};

const FAN_CLASS_CONTENT: libc::c_uint = 0x0000_0004;
const FAN_CLOEXEC: libc::c_uint = 0x0000_0001;
const FAN_MARK_ADD: libc::c_uint = 0x0000_0001;
const FAN_MARK_MOUNT: libc::c_uint = 0x0000_0010;
const FAN_OPEN_PERM: u64 = 0x0001_0000;
const FAN_OPEN_EXEC_PERM: u64 = 0x0004_0000;
const FAN_ALLOW: u32 = 0x01;
const FAN_DENY: u32 = 0x02;

#[repr(C)]
struct FanotifyEventMetadata {
    event_len: u32,
    vers: u8,
    reserved: u8,
    metadata_len: u16,
    mask: u64,
    fd: i32,
    pid: i32,
}

#[repr(C)]
struct FanotifyResponse {
    fd: i32,
    response: u32,
}

/// Synchronous `fanotify` guard that evaluates `FAN_OPEN_EXEC_PERM` / `FAN_OPEN_PERM`
/// events on Linux mounts (requires `CAP_SYS_ADMIN`).
pub struct FanotifyShield {
    fan_fd: RawFd,
}

impl FanotifyShield {
    pub fn init(mount_points: &[PathBuf]) -> Result<Self> {
        let fan_fd = unsafe {
            libc::fanotify_init(
                FAN_CLASS_CONTENT | FAN_CLOEXEC,
                (libc::O_RDONLY | libc::O_LARGEFILE) as libc::c_uint,
            )
        };
        if fan_fd < 0 {
            return Err(anyhow!(
                "fanotify_init failed (requires root/CAP_SYS_ADMIN): {}",
                std::io::Error::last_os_error()
            ));
        }

        let mask = FAN_OPEN_PERM | FAN_OPEN_EXEC_PERM;
        for mp in mount_points {
            if let Ok(cpath) = CString::new(mp.to_string_lossy().as_bytes()) {
                let rc = unsafe {
                    libc::fanotify_mark(
                        fan_fd,
                        FAN_MARK_ADD | FAN_MARK_MOUNT,
                        mask,
                        libc::AT_FDCWD,
                        cpath.as_ptr(),
                    )
                };
                if rc == 0 {
                    info!("Linux fanotify permission hook active on {}", mp.display());
                } else {
                    warn!(
                        "fanotify_mark failed on {}: {}",
                        mp.display(),
                        std::io::Error::last_os_error()
                    );
                }
            }
        }

        Ok(Self { fan_fd })
    }

    /// Runs the blocking `fanotify` decision loop in a dedicated OS thread.
    /// `should_allow(pid, path)` returns `true` to allow or `false` to deny (`EPERM`).
    pub fn run_blocking<F>(self, mut should_allow: F)
    where
        F: FnMut(u32, &Path) -> bool + Send + 'static,
    {
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                let len = unsafe {
                    libc::read(
                        self.fan_fd,
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                    )
                };
                if len <= 0 {
                    break;
                }

                let mut offset = 0usize;
                while offset + std::mem::size_of::<FanotifyEventMetadata>() <= len as usize {
                    let meta = unsafe {
                        &*(buf.as_ptr().add(offset) as *const FanotifyEventMetadata)
                    };
                    if meta.event_len == 0 {
                        break;
                    }

                    if meta.fd >= 0 {
                        let proc_fd_path = format!("/proc/self/fd/{}", meta.fd);
                        let resolved = fs::read_link(&proc_fd_path)
                            .unwrap_or_else(|_| PathBuf::from("<unknown>"));

                        let allow = should_allow(meta.pid as u32, &resolved);
                        let resp = FanotifyResponse {
                            fd: meta.fd,
                            response: if allow { FAN_ALLOW } else { FAN_DENY },
                        };

                        unsafe {
                            libc::write(
                                self.fan_fd,
                                &resp as *const FanotifyResponse as *const libc::c_void,
                                std::mem::size_of::<FanotifyResponse>(),
                            );
                            libc::close(meta.fd);
                        }
                    }

                    offset += meta.event_len as usize;
                }
            }
            unsafe {
                libc::close(self.fan_fd);
            }
        });
    }
}
