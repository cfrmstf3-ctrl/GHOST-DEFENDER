// SPDX-License-Identifier: GPL-2.0
// GHOST DEFENDER — Linux Kernel eBPF LSM Shield
// Requires Linux 5.7+ with CONFIG_BPF_LSM=y and boot parameter lsm=...,bpf

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "ghost_shared.h"

#define EPERM   1
#define EACCES  13
#define AF_INET 2

char LICENSE[] SEC("license") = "GPL";

// Ring buffer for streaming kernel telemetry to the Rust user-mode daemon
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22); // 4 MiB ring buffer
} ghost_events SEC(".maps");

// O(1) kernel-space blocklist of malicious IPv4 addresses (network byte order)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u32);
    __type(value, __u8);
} blocked_ipv4_map SEC(".maps");

// Protected PIDs (Ghost Defender daemon) guarded against unauthorized kill/ptrace
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u32);
    __type(value, __u8);
} protected_pids_map SEC(".maps");

// Emergency host network isolation switch (key=0, value=1 => isolate host)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8);
} host_isolated_map SEC(".maps");

static __always_inline struct ghost_event_packet *alloc_event(__u32 type) {
    struct ghost_event_packet *ev = bpf_ringbuf_reserve(&ghost_events, sizeof(*ev), 0);
    if (!ev) {
        return 0;
    }
    __builtin_memset(ev, 0, sizeof(*ev));
    ev->version      = GHOST_PROTOCOL_VERSION;
    ev->event_type   = type;
    ev->pid          = (__u32)(bpf_get_current_pid_tgid() >> 32);
    ev->uid          = (__u32)(bpf_get_current_uid_gid() & 0xFFFFFFFF);
    ev->timestamp_ns = bpf_ktime_get_ns();

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    ev->ppid = BPF_CORE_READ(task, real_parent, tgid);
    return ev;
}

// 1. Kernel Anti-Tamper: block unauthorized signals targeting Ghost Defender PIDs
SEC("lsm/task_kill")
int BPF_PROG(ghost_task_kill, struct task_struct *p, struct kernel_siginfo *info, int sig, const struct cred *cred) {
    __u32 target_pid = BPF_CORE_READ(p, tgid);
    __u32 caller_pid = (__u32)(bpf_get_current_pid_tgid() >> 32);

    if (caller_pid != target_pid) {
        __u8 *protected = bpf_map_lookup_elem(&protected_pids_map, &target_pid);
        if (protected && *protected == 1) {
            struct ghost_event_packet *ev = alloc_event(GHOST_EVENT_SELF_PROTECT_TAMPER);
            if (ev) {
                ev->ppid = target_pid;
                ev->flags = (__u16)sig;
                bpf_get_current_comm(&ev->path, sizeof(ev->path));
                bpf_ringbuf_submit(ev, 0);
            }
            return -EPERM;
        }
    }
    return 0;
}

// 1B. Kernel Anti-Injection: block unauthorized ptrace against protected Ghost Defender PIDs
SEC("lsm/ptrace_access_check")
int BPF_PROG(ghost_ptrace_check, struct task_struct *child, unsigned int mode) {
    __u32 target_pid = BPF_CORE_READ(child, tgid);
    __u32 caller_pid = (__u32)(bpf_get_current_pid_tgid() >> 32);

    if (caller_pid != target_pid) {
        __u8 *protected = bpf_map_lookup_elem(&protected_pids_map, &target_pid);
        if (protected && *protected == 1) {
            struct ghost_event_packet *ev = alloc_event(GHOST_EVENT_SELF_PROTECT_TAMPER);
            if (ev) {
                ev->ppid = target_pid;
                ev->flags = (__u16)mode;
                bpf_get_current_comm(&ev->path, sizeof(ev->path));
                bpf_ringbuf_submit(ev, 0);
            }
            return -EPERM;
        }
    }
    return 0;
}

// 2. Process Execution Hook: stream every execve binary path to Rust EDR engine
SEC("lsm/bprm_check_security")
int BPF_PROG(ghost_bprm_check, struct linux_binprm *bprm) {
    struct ghost_event_packet *ev = alloc_event(GHOST_EVENT_PROCESS_CREATE);
    if (ev) {
        const char *filename = BPF_CORE_READ(bprm, filename);
        if (filename) {
            bpf_probe_read_kernel_str(ev->path, sizeof(ev->path), filename);
        }
        bpf_ringbuf_submit(ev, 0);
    }
    return 0;
}

// 3. Kernel Network Shield: block outbound IPv4 C2 connections in kernel space
SEC("lsm/socket_connect")
int BPF_PROG(ghost_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen) {
    if (!address || addrlen < (int)sizeof(struct sockaddr_in)) {
        return 0;
    }

    __u16 family = 0;
    bpf_probe_read_kernel(&family, sizeof(family), &address->sa_family);
    if (family != AF_INET) {
        return 0;
    }

    struct sockaddr_in sin = {};
    bpf_probe_read_kernel(&sin, sizeof(sin), address);

    // Check emergency host network isolation flag
    __u32 zero = 0;
    __u8 *isolated = bpf_map_lookup_elem(&host_isolated_map, &zero);
    if (isolated && *isolated == 1) {
        __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
        __u8 *is_daemon = bpf_map_lookup_elem(&protected_pids_map, &pid);
        if (!is_daemon || *is_daemon != 1) {
            return -EACCES;
        }
    }

    __u32 remote_ip = sin.sin_addr.s_addr;
    __u8 *blocked = bpf_map_lookup_elem(&blocked_ipv4_map, &remote_ip);
    if (blocked && *blocked == 1) {
        struct ghost_event_packet *ev = alloc_event(GHOST_EVENT_NETWORK_CONNECT);
        if (ev) {
            ev->remote_ipv4 = remote_ip;
            ev->remote_port = __builtin_bswap16(sin.sin_port);
            bpf_get_current_comm(&ev->path, sizeof(ev->path));
            bpf_ringbuf_submit(ev, 0);
        }
        return -EACCES;
    }
    return 0;
}

// 4. Sensitive File Access Hook: emit telemetry for file opens
SEC("lsm/file_open")
int BPF_PROG(ghost_file_open, struct file *file) {
    const unsigned char *name = BPF_CORE_READ(file, f_path.dentry, d_name.name);
    if (!name) {
        return 0;
    }

    char fname[64] = {};
    bpf_probe_read_kernel_str(fname, sizeof(fname), name);

    // Flag attempts to open /etc/shadow or Ghost Defender canary files
    if ((fname[0] == 's' && fname[1] == 'h' && fname[2] == 'a' && fname[3] == 'd' && fname[4] == 'o' && fname[5] == 'w' && fname[6] == '\0') ||
        (fname[0] == '.' && fname[1] == 'g' && fname[2] == 'h' && fname[3] == 'o' && fname[4] == 's' && fname[5] == 't')) {
        struct ghost_event_packet *ev = alloc_event(GHOST_EVENT_FILE_OPEN_SENSITIVE);
        if (ev) {
            __builtin_memcpy(ev->path, fname, sizeof(fname));
            bpf_ringbuf_submit(ev, 0);
        }
    }
    return 0;
}

// 5. Fileless ELF Detection: monitor memfd_create() (in-memory anonymous executable staging)
SEC("tracepoint/syscalls/sys_enter_memfd_create")
int ghost_tp_memfd_create(struct trace_event_raw_sys_enter *ctx) {
    struct ghost_event_packet *ev = alloc_event(GHOST_EVENT_FILELESS_MEMFD);
    if (ev) {
        const char *uname = (const char *)ctx->args[0];
        if (uname) {
            bpf_probe_read_user_str(ev->path, sizeof(ev->path), uname);
        }
        ev->flags = (__u16)ctx->args[1];
        bpf_ringbuf_submit(ev, 0);
    }
    return 0;
}

// 6. Fileless ELF Execution: monitor execveat() (executing directly from memfd/fd)
SEC("tracepoint/syscalls/sys_enter_execveat")
int ghost_tp_execveat(struct trace_event_raw_sys_enter *ctx) {
    struct ghost_event_packet *ev = alloc_event(GHOST_EVENT_FILELESS_EXECVEAT);
    if (ev) {
        const char *pathname = (const char *)ctx->args[1];
        if (pathname) {
            bpf_probe_read_user_str(ev->path, sizeof(ev->path), pathname);
        }
        ev->flags = (__u16)ctx->args[4]; // AT_EMPTY_PATH (0x1000) indicates fd-only exec
        bpf_ringbuf_submit(ev, 0);
    }
    return 0;
}

// 7. Cgroup v2 IPv4 Connect Filter: alternative kernel network enforcement hook
SEC("cgroup/connect4")
int ghost_cgroup_connect4(struct bpf_sock_addr *ctx) {
    __u32 zero = 0;
    __u8 *isolated = bpf_map_lookup_elem(&host_isolated_map, &zero);
    if (isolated && *isolated == 1) {
        return 0; // 0 = reject connection in cgroup/connect4
    }

    __u32 remote_ip = ctx->user_ip4;
    __u8 *blocked = bpf_map_lookup_elem(&blocked_ipv4_map, &remote_ip);
    if (blocked && *blocked == 1) {
        return 0; // Block C2 IP at cgroup socket layer
    }
    return 1; // 1 = allow
}

// 8. RAM Patrol Hook: detect processes flipping memory pages to RWX (PROT_READ|PROT_WRITE|PROT_EXEC = 7)
SEC("tracepoint/syscalls/sys_enter_mprotect")
int ghost_tp_mprotect_rwx(struct trace_event_raw_sys_enter *ctx) {
    unsigned long prot = ctx->args[2];
    // PROT_READ (1) | PROT_WRITE (2) | PROT_EXEC (4) == 7
    if ((prot & 0x7) == 0x7) {
        struct ghost_event_packet *ev = alloc_event(GHOST_EVENT_RAM_RWX_MPROTECT);
        if (ev) {
            ev->flags = (__u16)prot;
            bpf_get_current_comm(&ev->path, sizeof(ev->path));
            bpf_ringbuf_submit(ev, 0);
        }
    }
    return 0;
}
