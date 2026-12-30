#include "include/CSpyglass.h"

#include <errno.h>
#include <libproc.h>
#include <pcap/pcap.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// Exported by Apple's system libpcap (/usr/lib/libpcap.A.dylib) but omitted from public headers.
extern int pcap_set_want_pktap(pcap_t *p, int v);
extern pcap_dumper_t *pcap_ng_dump_open(pcap_t *p, const char *fname);
extern int pcap_ng_dump_pktap(pcap_t *p, pcap_dumper_t *dumper, const struct pcap_pkthdr *h, const u_char *sp);
extern void pcap_ng_dump_close(pcap_dumper_t *dumper);

struct spyglass_handle {
    pcap_t *pcap;
    pcap_dumper_t *ng_dumper;
    int32_t dlt;
};

typedef struct dispatch_ctx {
    spyglass_handle_t *handle;
    spyglass_packet_callback callback;
    void *user_context;
} dispatch_ctx_t;

static void write_error(char *errbuf, size_t errbuf_len, const char *msg) {
    if (errbuf != NULL && errbuf_len > 0) {
        snprintf(errbuf, errbuf_len, "%s", msg ? msg : "unknown error");
    }
}

static void pcap_trampoline(u_char *user, const struct pcap_pkthdr *hdr, const u_char *bytes) {
    dispatch_ctx_t *ctx = (dispatch_ctx_t *)user;
    if (ctx == NULL || hdr == NULL || bytes == NULL) {
        return;
    }
    if (ctx->handle->ng_dumper != NULL && ctx->handle->dlt == DLT_PKTAP) {
        pcap_ng_dump_pktap(ctx->handle->pcap, ctx->handle->ng_dumper, hdr, bytes);
    }
    if (ctx->callback != NULL) {
        ctx->callback(
            ctx->user_context,
            (int64_t)hdr->ts.tv_sec,
            (int32_t)hdr->ts.tv_usec,
            (uint32_t)hdr->caplen,
            (uint32_t)hdr->len,
            (const uint8_t *)bytes
        );
    }
}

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
) {
    char pcap_err[PCAP_ERRBUF_SIZE];
    memset(pcap_err, 0, sizeof(pcap_err));

    const char *dev = (device != NULL && device[0] != '\0') ? device : "pktap,all";
    pcap_t *p = pcap_create(dev, pcap_err);
    if (p == NULL) {
        write_error(errbuf, errbuf_len, pcap_err);
        return NULL;
    }

    if (want_pktap) {
        pcap_set_want_pktap(p, 1);
    }
    if (snaplen > 0) {
        pcap_set_snaplen(p, snaplen);
    }
    pcap_set_promisc(p, 0);
    if (timeout_ms > 0) {
        pcap_set_timeout(p, timeout_ms);
    }
    if (buffer_bytes > 0) {
        pcap_set_buffer_size(p, buffer_bytes);
    }

    int rc = pcap_activate(p);
    if (rc < 0) {
        char msg[512];
        snprintf(msg, sizeof(msg), "pcap_activate(%s) failed: %s", dev, pcap_geterr(p));
        write_error(errbuf, errbuf_len, msg);
        pcap_close(p);
        return NULL;
    }

    int dlt = pcap_datalink(p);

    if (bpf_filter != NULL && bpf_filter[0] != '\0' && dlt != DLT_PKTAP) {
        struct bpf_program prog;
        if (pcap_compile(p, &prog, bpf_filter, 1, PCAP_NETMASK_UNKNOWN) < 0) {
            char msg[512];
            snprintf(msg, sizeof(msg), "pcap_compile(%s) failed: %s", bpf_filter, pcap_geterr(p));
            write_error(errbuf, errbuf_len, msg);
            pcap_close(p);
            return NULL;
        }
        if (pcap_setfilter(p, &prog) < 0) {
            char msg[512];
            snprintf(msg, sizeof(msg), "pcap_setfilter failed: %s", pcap_geterr(p));
            write_error(errbuf, errbuf_len, msg);
            pcap_freecode(&prog);
            pcap_close(p);
            return NULL;
        }
        pcap_freecode(&prog);
    }

    pcap_dumper_t *ng_dumper = NULL;
    if (pcapng_path != NULL && pcapng_path[0] != '\0') {
        ng_dumper = pcap_ng_dump_open(p, pcapng_path);
        if (ng_dumper == NULL) {
            char msg[512];
            snprintf(msg, sizeof(msg), "pcap_ng_dump_open(%s) failed: %s", pcapng_path, pcap_geterr(p));
            write_error(errbuf, errbuf_len, msg);
            pcap_close(p);
            return NULL;
        }
    }

    spyglass_handle_t *handle = calloc(1, sizeof(spyglass_handle_t));
    if (handle == NULL) {
        write_error(errbuf, errbuf_len, "out of memory");
        if (ng_dumper != NULL) {
            pcap_ng_dump_close(ng_dumper);
        }
        pcap_close(p);
        return NULL;
    }

    handle->pcap = p;
    handle->ng_dumper = ng_dumper;
    handle->dlt = dlt;
    return handle;
}

int32_t spyglass_datalink(spyglass_handle_t *handle) {
    if (handle == NULL) {
        return -1;
    }
    return handle->dlt;
}

int32_t spyglass_dispatch(
    spyglass_handle_t *handle,
    int32_t max_packets,
    spyglass_packet_callback callback,
    void *context
) {
    if (handle == NULL || handle->pcap == NULL) {
        return -1;
    }
    dispatch_ctx_t ctx = {
        .handle = handle,
        .callback = callback,
        .user_context = context
    };
    return (int32_t)pcap_dispatch(handle->pcap, max_packets, pcap_trampoline, (u_char *)&ctx);
}

void spyglass_breakloop(spyglass_handle_t *handle) {
    if (handle != NULL && handle->pcap != NULL) {
        pcap_breakloop(handle->pcap);
    }
}

int32_t spyglass_get_stats(spyglass_handle_t *handle, spyglass_stats_t *out_stats) {
    if (handle == NULL || handle->pcap == NULL || out_stats == NULL) {
        return -1;
    }
    struct pcap_stat st;
    memset(&st, 0, sizeof(st));
    if (pcap_stats(handle->pcap, &st) != 0) {
        return -1;
    }
    out_stats->packets_received = (uint64_t)st.ps_recv;
    out_stats->packets_dropped_kernel = (uint64_t)st.ps_drop;
    out_stats->packets_dropped_interface = (uint64_t)st.ps_ifdrop;
    return 0;
}

void spyglass_close(spyglass_handle_t *handle) {
    if (handle == NULL) {
        return;
    }
    if (handle->ng_dumper != NULL) {
        pcap_ng_dump_close(handle->ng_dumper);
        handle->ng_dumper = NULL;
    }
    if (handle->pcap != NULL) {
        pcap_close(handle->pcap);
        handle->pcap = NULL;
    }
    free(handle);
}

int32_t spyglass_proc_path(int32_t pid, char *buf, uint32_t buf_len) {
    if (pid <= 0 || buf == NULL || buf_len == 0) {
        return 0;
    }
    int ret = proc_pidpath((int)pid, buf, buf_len);
    return ret > 0 ? (int32_t)ret : 0;
}

bool spyglass_proc_parent(
    int32_t pid,
    int32_t *out_ppid,
    char *parent_name_buf,
    size_t parent_name_len
) {
    if (pid <= 0 || out_ppid == NULL) {
        return false;
    }
    struct proc_bsdshortinfo info = {0};
    int ret = proc_pidinfo((int)pid, PROC_PIDT_SHORTBSDINFO, 0, &info, (int)sizeof(info));
    if (ret <= 0 || info.pbsi_ppid == 0) {
        return false;
    }
    *out_ppid = (int32_t)info.pbsi_ppid;
    if (parent_name_buf != NULL && parent_name_len > 0) {
        parent_name_buf[0] = '\0';
        struct proc_bsdshortinfo pinfo = {0};
        int pret = proc_pidinfo((int)info.pbsi_ppid, PROC_PIDT_SHORTBSDINFO, 0, &pinfo, (int)sizeof(pinfo));
        if (pret > 0 && pinfo.pbsi_comm[0] != '\0') {
            snprintf(parent_name_buf, parent_name_len, "%s", pinfo.pbsi_comm);
        } else {
            proc_name((int)info.pbsi_ppid, parent_name_buf, (uint32_t)parent_name_len);
        }
    }
    return true;
}

bool spyglass_invoking_user_home(
    char *home_buf,
    size_t home_buf_len,
    uint32_t *out_uid,
    uint32_t *out_gid
) {
    const char *sudo_uid_str = getenv("SUDO_UID");
    const char *sudo_gid_str = getenv("SUDO_GID");
    const char *sudo_user = getenv("SUDO_USER");

    if (sudo_user != NULL && sudo_user[0] != '\0') {
        struct passwd *pw = getpwnam(sudo_user);
        if (pw != NULL && pw->pw_dir != NULL) {
            if (home_buf != NULL && home_buf_len > 0) {
                snprintf(home_buf, home_buf_len, "%s", pw->pw_dir);
            }
            if (out_uid != NULL) {
                *out_uid = sudo_uid_str ? (uint32_t)strtoul(sudo_uid_str, NULL, 10) : (uint32_t)pw->pw_uid;
            }
            if (out_gid != NULL) {
                *out_gid = sudo_gid_str ? (uint32_t)strtoul(sudo_gid_str, NULL, 10) : (uint32_t)pw->pw_gid;
            }
            return true;
        }
    }

    uid_t uid = getuid();
    struct passwd *pw = getpwuid(uid);
    if (pw != NULL && pw->pw_dir != NULL) {
        if (home_buf != NULL && home_buf_len > 0) {
            snprintf(home_buf, home_buf_len, "%s", pw->pw_dir);
        }
        if (out_uid != NULL) {
            *out_uid = (uint32_t)pw->pw_uid;
        }
        if (out_gid != NULL) {
            *out_gid = (uint32_t)pw->pw_gid;
        }
        return true;
    }

    const char *home = getenv("HOME");
    if (home != NULL && home[0] != '\0') {
        if (home_buf != NULL && home_buf_len > 0) {
            snprintf(home_buf, home_buf_len, "%s", home);
        }
        if (out_uid != NULL) {
            *out_uid = (uint32_t)uid;
        }
        if (out_gid != NULL) {
            *out_gid = (uint32_t)getgid();
        }
        return true;
    }
    return false;
}
