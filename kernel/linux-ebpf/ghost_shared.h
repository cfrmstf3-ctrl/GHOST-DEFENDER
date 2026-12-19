#ifndef GHOST_SHARED_H
#define GHOST_SHARED_H

#define GHOST_PROTOCOL_VERSION 1
#define GHOST_MAX_PATH         260

enum ghost_event_type {
    GHOST_EVENT_PROCESS_CREATE       = 1,
    GHOST_EVENT_PROCESS_EXIT         = 2,
    GHOST_EVENT_FILE_WRITE           = 3,
    GHOST_EVENT_FILE_RENAME          = 4,
    GHOST_EVENT_FILE_DELETE          = 5,
    GHOST_EVENT_FILE_OPEN_SENSITIVE  = 6,
    GHOST_EVENT_NETWORK_CONNECT      = 7,
    GHOST_EVENT_REGISTRY_PERSISTENCE = 8,
    GHOST_EVENT_SELF_PROTECT_TAMPER  = 9,
    GHOST_EVENT_FILELESS_MEMFD       = 10,
    GHOST_EVENT_FILELESS_EXECVEAT    = 11,
    GHOST_EVENT_RAM_RWX_MPROTECT     = 12,
};

struct ghost_event_packet {
    unsigned int       version;
    unsigned int       event_type;
    unsigned int       pid;
    unsigned int       ppid;
    unsigned int       uid;
    unsigned int       remote_ipv4;
    unsigned short     remote_port;
    unsigned short     flags;
    unsigned long long timestamp_ns;
    char               path[GHOST_MAX_PATH];
} __attribute__((packed));

#endif /* GHOST_SHARED_H */
