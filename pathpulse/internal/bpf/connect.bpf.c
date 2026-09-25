//go:build ignore

#include "vmlinux.h"

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define PATHPULSE_SCHEMA_V2 2
#define PATHPULSE_AF_INET 2

#define PATHPULSE_KIND_CONNECT_STARTED 1
#define PATHPULSE_KIND_CONNECT_OUTCOME 2
#define PATHPULSE_KIND_RETRANSMIT      3

#define PATHPULSE_OUTCOME_NONE                   0
#define PATHPULSE_OUTCOME_ESTABLISHED            1
#define PATHPULSE_OUTCOME_SETUP_ERROR            2
#define PATHPULSE_OUTCOME_CLOSE_ERROR            3
#define PATHPULSE_OUTCOME_UNKNOWN_CANCELED       4
#define PATHPULSE_OUTCOME_INTERNAL_INCONSISTENCY 5

#define PATHPULSE_FLAG_FEXIT_READY       (1ULL << 0)
#define PATHPULSE_FLAG_ESTABLISHED_READY (1ULL << 1)
#define PATHPULSE_FLAG_CLOSE_READY       (1ULL << 2)
#define PATHPULSE_FLAG_OUTCOME_CLAIMED   (1ULL << 3)
#define PATHPULSE_FLAG_OUTCOME_DONE      (1ULL << 4)
#define PATHPULSE_FLAG_DELETE_CLAIMED    (1ULL << 5)
#define PATHPULSE_FLAG_FEXIT_NEGATIVE    (1ULL << 6)
#define PATHPULSE_FLAG_FEXIT_POSITIVE    (1ULL << 7)

#define METADATA_MAX_ENTRIES 65536

enum pathpulse_stat {
    PATHPULSE_STAT_CONNECT_STARTED_EMITTED = 0,
    PATHPULSE_STAT_RING_RESERVE_FAILED     = 1,
    PATHPULSE_STAT_METADATA_INSERT_OK      = 2,
    PATHPULSE_STAT_METADATA_INSERT_FAIL    = 3,
    PATHPULSE_STAT_METADATA_MISS           = 4,
    PATHPULSE_STAT_OUTCOME_EMITTED         = 5,
    PATHPULSE_STAT_OUTCOME_DROPPED         = 6,
    PATHPULSE_STAT_RETRANSMIT_EMITTED      = 7,
    PATHPULSE_STAT_COUNT                   = 8,
};

/* M1 wire ABI (ADR 0004). 80 bytes, all u64 fields 8-byte aligned. */
struct event_v2 {
    __u16 schema_version;
    __u8  event_kind;
    __u8  family;
    __u8  outcome;
    __u8  old_state;
    __u8  new_state;
    __u8  _pad0;
    __u64 observed_at_ns;
    __u64 connect_start_ns;
    __u64 cgroup_id;
    __u32 tgid;
    __u32 tid;
    __u32 uid;
    __u32 positive_errno;
    __be32 source_addr;
    __be32 destination_addr;
    __be16 source_port;
    __be16 destination_port;
    __u32 retransmit_count;
    __u8  command[16];
};

_Static_assert(sizeof(struct event_v2) == 80, "event_v2 ABI changed");
_Static_assert(__builtin_offsetof(struct event_v2, observed_at_ns) == 8,
               "event_v2 timestamp offset changed");
_Static_assert(__builtin_offsetof(struct event_v2, connect_start_ns) == 16,
               "event_v2 connect_start_ns offset changed");
_Static_assert(__builtin_offsetof(struct event_v2, command) == 64,
               "event_v2 command offset changed");

/* Per-socket metadata stored at fentry, recovered by later hooks. */
struct sock_metadata {
    __u64 state_word;
    __u64 connect_start_ns;
    __u64 cgroup_id;
    __u32 tgid;
    __u32 tid;
    __u32 uid;
    __s32 fexit_ret;
    __be32 source_addr;
    __be32 destination_addr;
    __be16 source_port;
    __be16 destination_port;
    __u32 retransmit_count;
    __u8  command[16];
};

_Static_assert(sizeof(struct sock_metadata) == 72, "sock_metadata size changed");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
    __type(value, struct event_v2);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, METADATA_MAX_ENTRIES);
    __type(key, __u64);
    __type(value, struct sock_metadata);
} connections SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, PATHPULSE_STAT_COUNT);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

static __always_inline void increment_stat(__u32 key)
{
    __u64 *value = bpf_map_lookup_elem(&stats, &key);

    if (value)
        *value += 1;
}

static __always_inline void fill_event_from_metadata(
    struct event_v2 *event, struct sock_metadata *meta)
{
    event->connect_start_ns = meta->connect_start_ns;
    event->cgroup_id = meta->cgroup_id;
    event->tgid = meta->tgid;
    event->tid = meta->tid;
    event->uid = meta->uid;
    event->source_addr = meta->source_addr;
    event->destination_addr = meta->destination_addr;
    event->source_port = meta->source_port;
    event->destination_port = meta->destination_port;
    event->retransmit_count = meta->retransmit_count;
    __builtin_memcpy(event->command, meta->command, 16);
}

/*
 * Classify the connection state per the ADR 0003 table. Returns the
 * terminal outcome, or OUTCOME_NONE if more observations are needed.
 *
 * By the time CLOSE_READY is set, meta->fexit_ret already holds the
 * signed errno to report: the fexit hook writes the raw tcp_v4_connect
 * return value, and the state-change hook overwrites it with -sk_err
 * only when fexit reported no error (see pathpulse_state_change). So a
 * negative fexit_ret at this point means close_error; zero means
 * unknown_canceled.
 */
static __always_inline __u8 classify(__u64 state, struct sock_metadata *meta)
{
    if (!(state & PATHPULSE_FLAG_FEXIT_READY))
        return PATHPULSE_OUTCOME_NONE;

    if (state & PATHPULSE_FLAG_FEXIT_POSITIVE)
        return PATHPULSE_OUTCOME_INTERNAL_INCONSISTENCY;

    if (state & PATHPULSE_FLAG_FEXIT_NEGATIVE) {
        if (state & PATHPULSE_FLAG_ESTABLISHED_READY)
            return PATHPULSE_OUTCOME_INTERNAL_INCONSISTENCY;
        return PATHPULSE_OUTCOME_SETUP_ERROR;
    }

    if (state & PATHPULSE_FLAG_ESTABLISHED_READY)
        return PATHPULSE_OUTCOME_ESTABLISHED;

    if (state & PATHPULSE_FLAG_CLOSE_READY)
        return meta->fexit_ret < 0
            ? PATHPULSE_OUTCOME_CLOSE_ERROR
            : PATHPULSE_OUTCOME_UNKNOWN_CANCELED;

    return PATHPULSE_OUTCOME_NONE;
}

/*
 * Try to claim and emit a connection outcome. Called after each hook
 * that may produce a terminal state. Returns 1 if an outcome was emitted
 * or deliberately dropped, 0 otherwise.
 */
static __always_inline int try_emit_outcome(
    __u64 sk_key, struct sock_metadata *meta,
    __u8 old_state, __u8 new_state)
{
    __u64 state = __sync_fetch_and_or(&meta->state_word, 0);
    __u8 outcome = classify(state, meta);

    if (outcome == PATHPULSE_OUTCOME_NONE)
        return 0;

    __u64 prev = __sync_fetch_and_or(
        &meta->state_word, PATHPULSE_FLAG_OUTCOME_CLAIMED);
    if (prev & PATHPULSE_FLAG_OUTCOME_CLAIMED)
        return 0; /* another hook already claimed */

    struct event_v2 *event = bpf_ringbuf_reserve(
        &events, sizeof(*event), 0);
    if (!event) {
        increment_stat(PATHPULSE_STAT_OUTCOME_DROPPED);
    } else {
        __builtin_memset(event, 0, sizeof(*event));
        event->schema_version = PATHPULSE_SCHEMA_V2;
        event->event_kind = PATHPULSE_KIND_CONNECT_OUTCOME;
        event->family = PATHPULSE_AF_INET;
        event->outcome = outcome;
        event->old_state = old_state;
        event->new_state = new_state;
        event->observed_at_ns = bpf_ktime_get_ns();
        event->positive_errno = meta->fexit_ret < 0
            ? (__u32)(-(meta->fexit_ret)) : 0;
        fill_event_from_metadata(event, meta);

        bpf_ringbuf_submit(event, 0);
        increment_stat(PATHPULSE_STAT_OUTCOME_EMITTED);
    }
    __sync_fetch_and_or(&meta->state_word, PATHPULSE_FLAG_OUTCOME_DONE);

    /*
     * Immediate errors and inconsistencies: delete metadata now, whether
     * or not the ring reservation above succeeded. A dropped outcome
     * must not also leak its metadata entry.
     */
    if (outcome == PATHPULSE_OUTCOME_SETUP_ERROR ||
        outcome == PATHPULSE_OUTCOME_CLOSE_ERROR ||
        outcome == PATHPULSE_OUTCOME_UNKNOWN_CANCELED ||
        outcome == PATHPULSE_OUTCOME_INTERNAL_INCONSISTENCY) {
        __u64 dprev = __sync_fetch_and_or(
            &meta->state_word, PATHPULSE_FLAG_DELETE_CLAIMED);
        if (!(dprev & PATHPULSE_FLAG_DELETE_CLAIMED))
            bpf_map_delete_elem(&connections, &sk_key);
    }

    return 1;
}

SEC("fentry/tcp_v4_connect")
int BPF_PROG(pathpulse_connect_entry, struct sock *sk, struct sockaddr *uaddr, int addr_len)
{
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    __u64 pid_tgid, sk_key;
    struct sock_metadata meta = {};

    if (family != PATHPULSE_AF_INET)
        return 0;

    sk_key = (__u64)(unsigned long)sk;
    pid_tgid = bpf_get_current_pid_tgid();

    /*
     * At fentry the kernel has not yet chosen a local address/port or
     * copied the destination onto sk->__sk_common (that happens inside
     * this function's body). The destination is available now only via
     * the caller's uaddr argument; the source is captured later, at
     * fexit, once the kernel has assigned it.
     */
    struct sockaddr_in *usin = (struct sockaddr_in *)uaddr;

    meta.connect_start_ns = bpf_ktime_get_ns();
    meta.cgroup_id = bpf_get_current_cgroup_id();
    meta.tgid = pid_tgid >> 32;
    meta.tid = (__u32)pid_tgid;
    meta.uid = (__u32)bpf_get_current_uid_gid();
    meta.destination_addr = BPF_CORE_READ(usin, sin_addr.s_addr);
    meta.destination_port = BPF_CORE_READ(usin, sin_port);
    bpf_get_current_comm(meta.command, sizeof(meta.command));

    long err = bpf_map_update_elem(
        &connections, &sk_key, &meta, BPF_NOEXIST);
    if (err) {
        increment_stat(PATHPULSE_STAT_METADATA_INSERT_FAIL);
    } else {
        increment_stat(PATHPULSE_STAT_METADATA_INSERT_OK);
    }

    /* Emit connect_started regardless of metadata insert success. */
    struct event_v2 *event = bpf_ringbuf_reserve(
        &events, sizeof(*event), 0);
    if (!event) {
        increment_stat(PATHPULSE_STAT_RING_RESERVE_FAILED);
        return 0;
    }

    __builtin_memset(event, 0, sizeof(*event));
    event->schema_version = PATHPULSE_SCHEMA_V2;
    event->event_kind = PATHPULSE_KIND_CONNECT_STARTED;
    event->family = PATHPULSE_AF_INET;
    event->observed_at_ns = meta.connect_start_ns;
    event->cgroup_id = meta.cgroup_id;
    event->tgid = meta.tgid;
    event->tid = meta.tid;
    event->uid = meta.uid;
    event->source_addr = meta.source_addr;
    event->destination_addr = meta.destination_addr;
    event->source_port = meta.source_port;
    event->destination_port = meta.destination_port;
    __builtin_memcpy(event->command, meta.command, 16);

    bpf_ringbuf_submit(event, 0);
    increment_stat(PATHPULSE_STAT_CONNECT_STARTED_EMITTED);
    return 0;
}

SEC("fexit/tcp_v4_connect")
int BPF_PROG(pathpulse_connect_exit, struct sock *sk,
             struct sockaddr *uaddr, int addr_len, int ret)
{
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    __u64 sk_key;

    if (family != PATHPULSE_AF_INET)
        return 0;

    sk_key = (__u64)(unsigned long)sk;
    struct sock_metadata *meta = bpf_map_lookup_elem(
        &connections, &sk_key);
    if (!meta) {
        increment_stat(PATHPULSE_STAT_METADATA_MISS);
        return 0;
    }

    meta->fexit_ret = ret;
    /*
     * The kernel assigns the local address/port inside tcp_v4_connect,
     * so it is only reliably readable once the call returns.
     */
    meta->source_addr = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
    meta->source_port = bpf_htons(BPF_CORE_READ(sk, __sk_common.skc_num));

    __u64 flag = PATHPULSE_FLAG_FEXIT_READY;
    if (ret < 0)
        flag |= PATHPULSE_FLAG_FEXIT_NEGATIVE;
    else if (ret > 0)
        flag |= PATHPULSE_FLAG_FEXIT_POSITIVE;

    __sync_fetch_and_or(&meta->state_word, flag);
    try_emit_outcome(sk_key, meta, 0, 0);
    return 0;
}

SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(pathpulse_state_change,
             const struct sock *sk, int oldstate, int newstate)
{
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    __u64 sk_key;

    if (family != PATHPULSE_AF_INET)
        return 0;

    sk_key = (__u64)(unsigned long)sk;
    struct sock_metadata *meta = bpf_map_lookup_elem(
        &connections, &sk_key);
    if (!meta)
        return 0; /* not our socket (inbound, pre-agent, or evicted) */

    if (oldstate == BPF_TCP_SYN_SENT &&
        newstate == BPF_TCP_ESTABLISHED) {
        __sync_fetch_and_or(
            &meta->state_word, PATHPULSE_FLAG_ESTABLISHED_READY);
        try_emit_outcome(sk_key, meta, (__u8)oldstate, (__u8)newstate);
        return 0;
    }

    if (newstate == BPF_TCP_CLOSE) {
        /*
         * Store socket error for the classifier to distinguish
         * close_error from unknown_canceled. Reuse fexit_ret:
         * negative = error, zero = no error. Only write if fexit
         * hasn't already stored a negative value.
         */
        int sk_err = BPF_CORE_READ(sk, sk_err);
        if (sk_err > 0 && meta->fexit_ret >= 0)
            meta->fexit_ret = -sk_err;

        __sync_fetch_and_or(
            &meta->state_word, PATHPULSE_FLAG_CLOSE_READY);
        try_emit_outcome(sk_key, meta, (__u8)oldstate, (__u8)newstate);

        /* Established sockets reaching TCP_CLOSE: clean up metadata.
         * Non-established sockets are cleaned up by try_emit_outcome. */
        __u64 state = __sync_fetch_and_or(&meta->state_word, 0);
        if (state & PATHPULSE_FLAG_ESTABLISHED_READY) {
            __u64 dprev = __sync_fetch_and_or(
                &meta->state_word, PATHPULSE_FLAG_DELETE_CLAIMED);
            if (!(dprev & PATHPULSE_FLAG_DELETE_CLAIMED))
                bpf_map_delete_elem(&connections, &sk_key);
        }
        return 0;
    }

    return 0;
}

SEC("tp_btf/tcp_retransmit_skb")
int BPF_PROG(pathpulse_retransmit,
             const struct sock *sk, const struct sk_buff *skb)
{
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    __u64 sk_key;

    if (family != PATHPULSE_AF_INET)
        return 0;

    sk_key = (__u64)(unsigned long)sk;
    struct sock_metadata *meta = bpf_map_lookup_elem(
        &connections, &sk_key);
    if (!meta) {
        increment_stat(PATHPULSE_STAT_METADATA_MISS);
        return 0;
    }

    __sync_fetch_and_add(&meta->retransmit_count, 1);

    struct event_v2 *event = bpf_ringbuf_reserve(
        &events, sizeof(*event), 0);
    if (!event) {
        increment_stat(PATHPULSE_STAT_RING_RESERVE_FAILED);
        return 0;
    }

    __builtin_memset(event, 0, sizeof(*event));
    event->schema_version = PATHPULSE_SCHEMA_V2;
    event->event_kind = PATHPULSE_KIND_RETRANSMIT;
    event->family = PATHPULSE_AF_INET;
    event->observed_at_ns = bpf_ktime_get_ns();
    fill_event_from_metadata(event, meta);

    int sk_state = BPF_CORE_READ(sk, __sk_common.skc_state);
    event->old_state = (__u8)sk_state;
    event->new_state = (__u8)sk_state;

    bpf_ringbuf_submit(event, 0);
    increment_stat(PATHPULSE_STAT_RETRANSMIT_EMITTED);
    return 0;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
