#pragma once

#ifdef _KERNEL_MODE
#include <ntddk.h>
typedef UINT32 uint32_t;
typedef UINT16 uint16_t;
typedef UINT64 uint64_t;
#else
#include <stdint.h>
#endif

#define GHOST_PROTOCOL_VERSION 1
#define GHOST_MAX_PATH         260
#define GHOST_PORT_NAME        L"\\GhostDefenderPort"
#define GHOST_DEVICE_SYMLINK   L"\\DosDevices\\GhostDefender"

typedef enum _GHOST_EVENT_TYPE {
    GHOST_EVENT_PROCESS_CREATE       = 1,
    GHOST_EVENT_PROCESS_EXIT         = 2,
    GHOST_EVENT_FILE_WRITE           = 3,
    GHOST_EVENT_FILE_RENAME          = 4,
    GHOST_EVENT_FILE_DELETE          = 5,
    GHOST_EVENT_FILE_OPEN_SENSITIVE  = 6,
    GHOST_EVENT_NETWORK_CONNECT      = 7,
    GHOST_EVENT_REGISTRY_PERSISTENCE = 8,
    GHOST_EVENT_SELF_PROTECT_TAMPER  = 9
} GHOST_EVENT_TYPE;

typedef enum _GHOST_KERNEL_VERDICT {
    GHOST_VERDICT_ALLOW = 0,
    GHOST_VERDICT_BLOCK = 1,
    GHOST_VERDICT_KILL  = 2
} GHOST_KERNEL_VERDICT;

#pragma pack(push, 1)
typedef struct _GHOST_EVENT_PACKET {
    uint32_t version;
    uint32_t event_type;
    uint32_t pid;
    uint32_t ppid;
    uint32_t uid;
    uint32_t remote_ipv4;
    uint16_t remote_port;
    uint16_t flags;
    uint64_t timestamp_ns;
    char     path[GHOST_MAX_PATH];
} GHOST_EVENT_PACKET, *PGHOST_EVENT_PACKET;

typedef struct _GHOST_VERDICT_REPLY {
    uint32_t version;
    uint32_t pid;
    uint32_t verdict;
    uint32_t reserved;
} GHOST_VERDICT_REPLY, *PGHOST_VERDICT_REPLY;
#pragma pack(pop)
