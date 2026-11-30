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

#define PATHPULSE_E2BIG     7
#define PATHPULSE_EBUSY           16
#define PATHPULSE_EEXIST          17
#define PATHPULSE_EDEADLK         35
#define PATHPULSE_ETIMEDOUT       110
#define PATHPULSE_AF_INET6        10

/*
 * Sockets that may be treated as ESTABLISHED or later: if a tracked socket
 * leaves one of these states and the establishment was never observed, the
 * establishment transition was skipped. Always test with a bit mask; the
 * numeric state values are not ordered (SYN_SENT is 2, ESTABLISHED is 1).
 */
#define PATHPULSE_ESTABLISHED_OR_LATER_MASK     ((1u << BPF_TCP_ESTABLISHED) | (1u << BPF_TCP_FIN_WAIT1) |      (1u << BPF_TCP_FIN_WAIT2) | (1u << BPF_TCP_CLOSING) |      (1u << BPF_TCP_TIME_WAIT) | (1u << BPF_TCP_CLOSE_WAIT) |      (1u << BPF_TCP_LAST_ACK))

/*
 * Test-only fault injection. When non-zero, every Nth emitted connection
 * outcome is dropped without moving any counter, so the conservation check
 * has a live negative control on the shipped code path. Set only through the
 * loader's test option; the shipped value is 0.
 */
volatile const __u32 fault_drop_outcome_every_n;
static __u64 fault_outcome_seq;

enum pathpulse_stat {
    PATHPULSE_STAT_CONNECT_STARTED_EMITTED     = 0,
    /* Total of STARTED_RESERVE_FAILED and RETRANSMIT_RESERVE_FAILED. */
    PATHPULSE_STAT_RING_RESERVE_FAILED         = 1,
    PATHPULSE_STAT_METADATA_INSERT_OK          = 2,
    /* Total of the three INSERT_FAIL_* buckets. */
    PATHPULSE_STAT_METADATA_INSERT_FAIL        = 3,
    /* Total of METADATA_MISS_FEXIT and METADATA_MISS_RETRANSMIT. */
    PATHPULSE_STAT_METADATA_MISS               = 4,
    PATHPULSE_STAT_OUTCOME_EMITTED             = 5,
    PATHPULSE_STAT_OUTCOME_DROPPED             = 6,
    PATHPULSE_STAT_RETRANSMIT_EMITTED          = 7,
    PATHPULSE_STAT_STALE_REPLACED              = 8,
    PATHPULSE_STAT_STALE_REPLACED_SAME_SOCKET  = 9,
    PATHPULSE_STAT_STALE_MISMATCH_FEXIT        = 10,
    PATHPULSE_STAT_STALE_MISMATCH_STATE_CHANGE = 11,
    PATHPULSE_STAT_STALE_MISMATCH_RETRANSMIT   = 12,
    PATHPULSE_STAT_STALE_OUTCOME_LOST          = 13,
    PATHPULSE_STAT_FEXIT_STALE_SAME_SOCKET     = 14,
    PATHPULSE_STAT_FEXIT_SKIP_EVIDENCE         = 15,
    PATHPULSE_STAT_ESTABLISHED_INFERRED        = 16,
    PATHPULSE_STAT_INSERT_FAIL_E2BIG           = 17,
    /* -EBUSY, -EDEADLK and -ETIMEDOUT: the hash bucket lock was not taken. */
    PATHPULSE_STAT_INSERT_FAIL_LOCK            = 18,
    PATHPULSE_STAT_INSERT_FAIL_OTHER           = 19,
    PATHPULSE_STAT_METADATA_MISS_FEXIT         = 20,
    PATHPULSE_STAT_METADATA_MISS_RETRANSMIT    = 21,
    PATHPULSE_STAT_STARTED_RESERVE_FAILED      = 22,
    PATHPULSE_STAT_RETRANSMIT_RESERVE_FAILED   = 23,
    PATHPULSE_STAT_METADATA_DELETE_OK          = 24,
    PATHPULSE_STAT_METADATA_DELETE_FAIL        = 25,
    PATHPULSE_STAT_DELETE_CONTENDED            = 26,
    PATHPULSE_STAT_ENTRY_RECYCLED_DURING_READ  = 27,
    PATHPULSE_STAT_CONNECT_V4MAPPED_SKIPPED    = 28,
    PATHPULSE_STAT_RETRANSMIT_FAILED_IGNORED   = 29,
    PATHPULSE_STAT_COOKIE_ZERO                 = 30,
    /* Incremented before the insert, so it leads every other fentry stat. */
    PATHPULSE_STAT_FENTRY_ENTERED              = 31,
    /* A tracked socket that moved to LISTEN: it keeps its cookie, so the
     * entry would otherwise outlive the connect it described. */
    PATHPULSE_STAT_LISTEN_DISCARD              = 32,
    /* A connect on a socket in TCP_REPAIR mode: no SYN goes out and the
     * connect is left untracked. */
    PATHPULSE_STAT_CONNECT_REPAIR_SKIPPED      = 33,
    /* The entry that made the insert fail with EEXIST was gone by the
     * lookup. Nothing should delete an entry between the two, so this
     * must stay 0. */
    PATHPULSE_STAT_INSERT_LOOKUP_VANISHED      = 34,
    PATHPULSE_STAT_COUNT                       = 35,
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
    /* Socket cookie taken at fentry; never 0. Identifies the socket. */
    __u64 cookie;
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

_Static_assert(sizeof(struct sock_metadata) == 80, "sock_metadata size changed");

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
        __sync_fetch_and_add(value, 1);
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
 * Does this socket still own the entry? The entry's cookie was generated at
 * fentry by bpf_get_socket_cookie, which never returns 0 for a socket it
 * succeeded on (a 0 return is counted as cookie_zero and nothing is
 * inserted). So a tracked live socket never reads 0 here. A CO-RE read of
 * skc_cookie generates nothing: a socket that never went through fentry
 * reads 0, and a recycled socket struct has its cookie zeroed on allocation.
 * 0 therefore means "a different socket" and is a correct mismatch, not an
 * unknown to be tolerated. See the kernel facts memo, R2 and R3.
 */
static __always_inline int owns(const struct sock *sk, struct sock_metadata *meta)
{
    __u64 cookie = BPF_CORE_READ(sk, __sk_common.skc_cookie.counter);

    return cookie != 0 && cookie == meta->cookie;
}

/*
 * The only delete path.
 *
 * Never dereference meta, or any pointer into the map, after this returns,
 * and never after any update or delete on the same key. The element goes
 * straight back to the free list, and with a preemptible kernel another
 * program on this CPU (fentry inserting for a different socket, say) can pop
 * and overwrite it before the next instruction. Copy what you need into
 * locals first, and use only the locals afterwards.
 *
 * Returns 1 if this call won the delete claim and 0 if another call already
 * held it. Callers count what they found only on a win, so an entry whose
 * delete failed and left the claim set is not counted again by later hooks.
 */
static __always_inline int discard(__u64 sk_key, struct sock_metadata *meta)
{
    __u64 prev = __sync_fetch_and_or(
        &meta->state_word, PATHPULSE_FLAG_DELETE_CLAIMED);

    if (prev & PATHPULSE_FLAG_DELETE_CLAIMED) {
        increment_stat(PATHPULSE_STAT_DELETE_CONTENDED);
        return 0;
    }
    if (!(prev & PATHPULSE_FLAG_OUTCOME_CLAIMED))
        increment_stat(PATHPULSE_STAT_STALE_OUTCOME_LOST);
    if (!(prev & PATHPULSE_FLAG_FEXIT_READY))
        increment_stat(PATHPULSE_STAT_FEXIT_SKIP_EVIDENCE);

    if (bpf_map_delete_elem(&connections, &sk_key))
        increment_stat(PATHPULSE_STAT_METADATA_DELETE_FAIL);
    else
        increment_stat(PATHPULSE_STAT_METADATA_DELETE_OK);
    return 1;
}

/* Test-only: returns 1 when this outcome is to be dropped uncounted. */
static __always_inline int fault_drop_outcome(void)
{
    __u32 every = fault_drop_outcome_every_n;

    if (!every)
        return 0;
    return (__sync_fetch_and_add(&fault_outcome_seq, 1) + 1) % every == 0;
}

/*
 * Try to claim and emit a connection outcome. Called after each hook that
 * may produce a terminal state. It never deletes the entry; callers decide.
 *
 * Returns 1 if an outcome was emitted or deliberately dropped, 0 if there was
 * nothing to emit or another hook already claimed it, and -1 if the entry was
 * recycled by another socket while the event was being filled. After -1 the
 * caller must not touch meta again.
 */
static __always_inline int try_emit_outcome(
    const struct sock *sk, struct sock_metadata *meta,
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

        if (!owns(sk, meta)) {
            /* The element was recycled while it was being read. Write
             * nothing to meta, including OUTCOME_DONE: it would land on
             * the other connection's entry. */
            bpf_ringbuf_discard(event, 0);
            increment_stat(PATHPULSE_STAT_ENTRY_RECYCLED_DURING_READ);
            return -1;
        }

        if (fault_drop_outcome()) {
            bpf_ringbuf_discard(event, 0);
        } else {
            bpf_ringbuf_submit(event, 0);
            increment_stat(PATHPULSE_STAT_OUTCOME_EMITTED);
        }
    }
    __sync_fetch_and_or(&meta->state_word, PATHPULSE_FLAG_OUTCOME_DONE);
    return 1;
}

/* Count one fentry insert failure in the total and in its errno bucket. */
static __always_inline void count_insert_fail(long err)
{
    increment_stat(PATHPULSE_STAT_METADATA_INSERT_FAIL);
    if (err == -PATHPULSE_E2BIG)
        increment_stat(PATHPULSE_STAT_INSERT_FAIL_E2BIG);
    else if (err == -PATHPULSE_EBUSY || err == -PATHPULSE_EDEADLK ||
             err == -PATHPULSE_ETIMEDOUT)
        increment_stat(PATHPULSE_STAT_INSERT_FAIL_LOCK);
    else
        increment_stat(PATHPULSE_STAT_INSERT_FAIL_OTHER);
}

/*
 * Evict a stale entry. The caller decides same_socket from old before this
 * call, because old is not valid after it. Counts only when discard() won the
 * delete claim, so an entry whose delete is stuck is not counted again.
 */
static __always_inline int evict_stale(
    __u64 sk_key, struct sock_metadata *old, int same_socket)
{
    if (!discard(sk_key, old))
        return 0;
    increment_stat(PATHPULSE_STAT_STALE_REPLACED);
    if (same_socket)
        increment_stat(PATHPULSE_STAT_STALE_REPLACED_SAME_SOCKET);
    return 1;
}

/*
 * Insert the new entry. Any entry already under this key is stale (ADR 0003:
 * tcp_v4_connect is entered once per live socket), so it is looked up and
 * discarded, then the insert is tried once more. A lookup that finds nothing
 * means the entry vanished meanwhile; the insert is retried exactly once.
 * Returns 0 or the errno of the final failed insert.
 */
static __always_inline long insert_entry(__u64 sk_key, struct sock_metadata *meta)
{
    long err = bpf_map_update_elem(&connections, &sk_key, meta, BPF_NOEXIST);

    if (err != -PATHPULSE_EEXIST)
        return err;

    struct sock_metadata *old = bpf_map_lookup_elem(&connections, &sk_key);
    if (!old) {
        increment_stat(PATHPULSE_STAT_INSERT_LOOKUP_VANISHED);
        return bpf_map_update_elem(&connections, &sk_key, meta, BPF_NOEXIST);
    }

    /* Read what is needed from old before evict_stale(); it is not valid after. */
    int same_socket = old->cookie == meta->cookie;

    evict_stale(sk_key, old, same_socket);

    return bpf_map_update_elem(&connections, &sk_key, meta, BPF_NOEXIST);
}

/* Common entry filter: AF_INET TCP sockets only. Returns 1 to continue. */
static __always_inline int tracked_socket(const struct sock *sk)
{
    if (BPF_CORE_READ(sk, __sk_common.skc_family) != PATHPULSE_AF_INET)
        return 0;
    return BPF_CORE_READ(sk, sk_protocol) == IPPROTO_TCP;
}

SEC("fentry/tcp_v4_connect")
int BPF_PROG(pathpulse_connect_entry, struct sock *sk, void *uaddr, int addr_len)
{
    __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
    __u64 pid_tgid, sk_key;
    struct sock_metadata meta = {};

    if (BPF_CORE_READ(sk, sk_protocol) != IPPROTO_TCP)
        return 0;
    if (family == PATHPULSE_AF_INET6) {
        /* A v4-mapped connect reaches tcp_v4_connect through an AF_INET6
         * socket. It is not tracked; count it so it is not invisible. */
        increment_stat(PATHPULSE_STAT_CONNECT_V4MAPPED_SKIPPED);
        return 0;
    }
    if (family != PATHPULSE_AF_INET)
        return 0;

    sk_key = (__u64)(unsigned long)sk;
    struct tcp_sock *tp = (struct tcp_sock *)sk;
    if (BPF_CORE_READ_BITFIELD_PROBED(tp, repair)) {
        /* A repair connect sends no SYN and is not tracked. Evict any entry
         * left at this key, so the connect boundary still clears stale state;
         * a NULL lookup here is the normal case and moves nothing. */
        increment_stat(PATHPULSE_STAT_CONNECT_REPAIR_SKIPPED);
        struct sock_metadata *old = bpf_map_lookup_elem(&connections, &sk_key);
        if (old)
            evict_stale(sk_key, old, owns(sk, old));
        return 0;
    }

    /* Leads every other fentry stat. Nothing below may return before the
     * started event is emitted or its reservation failure is counted. */
    increment_stat(PATHPULSE_STAT_FENTRY_ENTERED);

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

    /* The helper generates the cookie if the socket has none. */
    meta.cookie = bpf_get_socket_cookie(sk);

    if (meta.cookie == 0) {
        increment_stat(PATHPULSE_STAT_COOKIE_ZERO);
        count_insert_fail(-PATHPULSE_EEXIST); /* lands in the "other" bucket */
    } else {
        long err = insert_entry(sk_key, &meta);

        if (err)
            count_insert_fail(err);
        else
            increment_stat(PATHPULSE_STAT_METADATA_INSERT_OK);
    }

    /* Emit connect_started regardless of metadata insert success. */
    struct event_v2 *event = bpf_ringbuf_reserve(
        &events, sizeof(*event), 0);
    if (!event) {
        increment_stat(PATHPULSE_STAT_STARTED_RESERVE_FAILED);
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
             void *uaddr, int addr_len, int ret)
{
    __u64 sk_key;

    if (!tracked_socket(sk))
        return 0;

    sk_key = (__u64)(unsigned long)sk;
    struct sock_metadata *meta = bpf_map_lookup_elem(
        &connections, &sk_key);
    if (!meta) {
        /* A repair connect is left untracked on purpose, so its miss is not
         * a lost entry. */
        if (!BPF_CORE_READ_BITFIELD_PROBED((struct tcp_sock *)sk, repair)) {
            increment_stat(PATHPULSE_STAT_METADATA_MISS);
            increment_stat(PATHPULSE_STAT_METADATA_MISS_FEXIT);
        }
        return 0;
    }

    /* Every ownership check comes before any write to meta. */
    if (!owns(sk, meta)) {
        if (discard(sk_key, meta))
            increment_stat(PATHPULSE_STAT_STALE_MISMATCH_FEXIT);
        return 0;
    }

    /*
     * Same socket, but is the entry from this call? Any of these means an
     * earlier connect on this socket left it behind and this call's fentry
     * did not run.
     */
    struct sockaddr_in *usin = (struct sockaddr_in *)uaddr;
    __u64 state = __sync_fetch_and_or(&meta->state_word, 0);
    int stale = (__u32)bpf_get_current_pid_tgid() != meta->tid ||
        (state & PATHPULSE_FLAG_FEXIT_READY) ||
        (state & PATHPULSE_FLAG_ESTABLISHED_READY) ||
        ((state & PATHPULSE_FLAG_CLOSE_READY) && ret >= 0) ||
        BPF_CORE_READ(usin, sin_addr.s_addr) != meta->destination_addr ||
        BPF_CORE_READ(usin, sin_port) != meta->destination_port;
    if (stale) {
        if (discard(sk_key, meta))
            increment_stat(PATHPULSE_STAT_FEXIT_STALE_SAME_SOCKET);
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
    if (try_emit_outcome(sk, meta, 0, 0) < 0)
        return 0;

    /* An early failure produces no state event, so clean up here. */
    if (ret != 0)
        discard(sk_key, meta);
    return 0;
}

/*
 * Body shared by the two identical state-change programs. Every counter and
 * emit is winner-only (flag bits are set with fetch_or and tested on the
 * previous value), so when both programs run for one transition the second
 * moves nothing. A transition is lost only if both programs are skipped.
 */
static __always_inline int handle_state_change(
    const struct sock *sk, int oldstate, int newstate)
{
    __u64 sk_key;

    /* Only transitions that can complete or settle an outcome, plus LISTEN. */
    if (newstate != BPF_TCP_CLOSE && newstate != BPF_TCP_LISTEN &&
        !(oldstate == BPF_TCP_SYN_SENT && newstate == BPF_TCP_ESTABLISHED) &&
        oldstate != BPF_TCP_ESTABLISHED)
        return 0;

    if (!tracked_socket(sk))
        return 0;

    sk_key = (__u64)(unsigned long)sk;
    struct sock_metadata *meta = bpf_map_lookup_elem(
        &connections, &sk_key);
    if (!meta)
        return 0; /* not our socket, already cleaned up, or evicted */

    /*
     * A socket can start a new life by listening after it closed. It keeps
     * its cookie, so owns() would still match; the entry belongs to the
     * finished connect and must go. Winner-only: the second program finds
     * the entry already gone.
     */
    if (newstate == BPF_TCP_LISTEN) {
        if (discard(sk_key, meta))
            increment_stat(PATHPULSE_STAT_LISTEN_DISCARD);
        return 0;
    }

    /* Every ownership check comes before any write to meta. */
    if (!owns(sk, meta)) {
        if (discard(sk_key, meta))
            increment_stat(PATHPULSE_STAT_STALE_MISMATCH_STATE_CHANGE);
        return 0;
    }

    if (oldstate == BPF_TCP_SYN_SENT && newstate == BPF_TCP_ESTABLISHED) {
        __sync_fetch_and_or(
            &meta->state_word, PATHPULSE_FLAG_ESTABLISHED_READY);
    } else if ((1u << oldstate) & PATHPULSE_ESTABLISHED_OR_LATER_MASK) {
        /* Past ESTABLISHED without ever seeing it: that transition was
         * skipped. Count only the flip. */
        __u64 prev = __sync_fetch_and_or(
            &meta->state_word, PATHPULSE_FLAG_ESTABLISHED_READY);
        if (!(prev & PATHPULSE_FLAG_ESTABLISHED_READY))
            increment_stat(PATHPULSE_STAT_ESTABLISHED_INFERRED);
    }

    if (newstate == BPF_TCP_CLOSE) {
        /*
         * Store socket error for the classifier to distinguish
         * close_error from unknown_canceled. Reuse fexit_ret:
         * negative = error, zero = no error. Only write if fexit
         * hasn't already stored a negative value. Idempotent.
         */
        int sk_err = BPF_CORE_READ(sk, sk_err);
        if (sk_err > 0 && meta->fexit_ret >= 0)
            meta->fexit_ret = -sk_err;

        __sync_fetch_and_or(
            &meta->state_word, PATHPULSE_FLAG_CLOSE_READY);
    }

    if (try_emit_outcome(sk, meta, (__u8)oldstate, (__u8)newstate) < 0)
        return 0;

    if (newstate == BPF_TCP_CLOSE) {
        /* Without FEXIT_READY or ESTABLISHED_READY this is an in-function
         * failure and fexit follows, so leave the entry for it. A CLOSE for
         * an entry that is already gone never gets here: the lookup missed. */
        __u64 state = __sync_fetch_and_or(&meta->state_word, 0);
        if (state & (PATHPULSE_FLAG_FEXIT_READY |
                     PATHPULSE_FLAG_ESTABLISHED_READY))
            discard(sk_key, meta);
    }
    return 0;
}

SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(pathpulse_state_change,
             const struct sock *sk, int oldstate, int newstate)
{
    return handle_state_change(sk, oldstate, newstate);
}

/* Identical to pathpulse_state_change: a nested run skips one program, not both. */
SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(pathpulse_state_change_b,
             const struct sock *sk, int oldstate, int newstate)
{
    return handle_state_change(sk, oldstate, newstate);
}

static __always_inline int handle_retransmit(
    const struct sock *sk, struct sock_metadata *meta, __u64 sk_key)
{
    /* Every ownership check comes before any write to meta. */
    if (!owns(sk, meta)) {
        if (discard(sk_key, meta))
            increment_stat(PATHPULSE_STAT_STALE_MISMATCH_RETRANSMIT);
        return 0;
    }

    __sync_fetch_and_add(&meta->retransmit_count, 1);

    struct event_v2 *event = bpf_ringbuf_reserve(
        &events, sizeof(*event), 0);
    if (!event) {
        increment_stat(PATHPULSE_STAT_RETRANSMIT_RESERVE_FAILED);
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

    if (!owns(sk, meta)) {
        bpf_ringbuf_discard(event, 0);
        increment_stat(PATHPULSE_STAT_ENTRY_RECYCLED_DURING_READ);
        return 0;
    }

    bpf_ringbuf_submit(event, 0);
    increment_stat(PATHPULSE_STAT_RETRANSMIT_EMITTED);
    return 0;
}

/*
 * tcp_retransmit_skb has two tracepoint shapes. Kernels up to v6.16 pass
 * (sk, skb); upstream v6.17 adds a trailing int err. The loader reads the running
 * kernel's BTF and loads exactly one of these two programs.
 */
SEC("tp_btf/tcp_retransmit_skb")
int BPF_PROG(pathpulse_retransmit,
             const struct sock *sk, const struct sk_buff *skb)
{
    if (!tracked_socket(sk))
        return 0;

    __u64 sk_key = (__u64)(unsigned long)sk;
    struct sock_metadata *meta = bpf_map_lookup_elem(
        &connections, &sk_key);
    if (!meta) {
        increment_stat(PATHPULSE_STAT_METADATA_MISS);
        increment_stat(PATHPULSE_STAT_METADATA_MISS_RETRANSMIT);
        return 0;
    }
    return handle_retransmit(sk, meta, sk_key);
}

SEC("tp_btf/tcp_retransmit_skb")
int BPF_PROG(pathpulse_retransmit_v7,
             const struct sock *sk, const struct sk_buff *skb, int err)
{
    if (!tracked_socket(sk))
        return 0;

    /* The retransmit did not go out. Any non-zero value is a failure,
     * including a positive NET_XMIT code. */
    if (err != 0) {
        increment_stat(PATHPULSE_STAT_RETRANSMIT_FAILED_IGNORED);
        return 0;
    }

    __u64 sk_key = (__u64)(unsigned long)sk;
    struct sock_metadata *meta = bpf_map_lookup_elem(
        &connections, &sk_key);
    if (!meta) {
        increment_stat(PATHPULSE_STAT_METADATA_MISS);
        increment_stat(PATHPULSE_STAT_METADATA_MISS_RETRANSMIT);
        return 0;
    }
    return handle_retransmit(sk, meta, sk_key);
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
