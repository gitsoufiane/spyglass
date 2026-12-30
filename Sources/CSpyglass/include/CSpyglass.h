#ifndef CSPYGLASS_H
#define CSPYGLASS_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

typedef struct spyglass_handle spyglass_handle_t;

typedef struct spyglass_stats {
    uint64_t packets_received;
    uint64_t packets_dropped_kernel;
    uint64_t packets_dropped_interface;
} spyglass_stats_t;

typedef void (*spyglass_packet_callback)(
    void *context,
    int64_t tv_sec,
    int32_t tv_usec,
    uint32_t caplen,
    uint32_t wirelen,
    const uint8_t *bytes
);

/// Opens a passive libpcap handle. Use "pktap,all" for all interfaces with macOS process metadata.
spyglass_handle_t *spyglass_open(
    const char *device,
    int32_t snaplen,
    int32_t buffer_bytes,
    int32_t timeout_ms,
    bool want_pktap,
    const char *bpf_filter,
    const char *pcapng_path,
    char *errbuf,
    size_t errbuf_len
);

/// Returns the active datalink type (e.g. DLT_PKTAP == 149 on macOS).
int32_t spyglass_datalink(spyglass_handle_t *handle);

/// Dispatches up to max_packets (0 or -1 for one buffer batch).
/// Returns number of packets processed, -2 on breakloop, or -1 on error.
int32_t spyglass_dispatch(
    spyglass_handle_t *handle,
    int32_t max_packets,
    spyglass_packet_callback callback,
    void *context
);

/// Thread-safe signal to exit spyglass_dispatch promptly.
void spyglass_breakloop(spyglass_handle_t *handle);

/// Reads kernel BPF capture statistics. Returns 0 on success.
int32_t spyglass_get_stats(spyglass_handle_t *handle, spyglass_stats_t *out_stats);

/// Closes capture handle, optional pcapng dumper, and destroys auto-cloned pktap interface.
void spyglass_close(spyglass_handle_t *handle);

/// Resolves executable path for a PID using Darwin proc_pidpath. Returns bytes written or 0.
int32_t spyglass_proc_path(int32_t pid, char *buf, uint32_t buf_len);

/// Resolves parent PID and parent process name via Darwin proc_pidinfo.
bool spyglass_proc_parent(
    int32_t pid,
    int32_t *out_ppid,
    char *parent_name_buf,
    size_t parent_name_len
);

/// Resolves real invoking user's home directory and uid/gid when launched via sudo.
bool spyglass_invoking_user_home(
    char *home_buf,
    size_t home_buf_len,
    uint32_t *out_uid,
    uint32_t *out_gid
);

#endif /* CSPYGLASS_H */
