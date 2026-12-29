/*
 * UDP in bursts, and what a socket needs for QUIC. No QUIC here.
 *
 * Taken from the C of Blood's package `quic` (MIT, Copyright (c) 2026 Anomaly; see LICENSE.quic) with the changes that
 * biroh made to it.
 */
#ifdef __linux__
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#endif
#ifdef __APPLE__
/* For IPV6_DONTFRAG. */
#define __APPLE_USE_RFC_3542
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

#if defined(__linux__) && !defined(UDP_SEGMENT)
#define UDP_SEGMENT 103
#endif
#if defined(__linux__) && !defined(UDP_GRO)
#define UDP_GRO 104
#endif

#define BQ_OK 0
#define BQ_MORE 1
#define BQ_ERR_INVALID_ARG -1
#define BQ_ERR_INVALID_STATE -5
#define BQ_ERR_INTERNAL -18

/* `Addr` in native.blood. */
typedef struct {
    uint8_t ip[16];
    uint32_t scope_id;
    uint16_t port;
    uint8_t family; /* 4 or 6; 0: none */
    uint8_t ecn; /* the two bits of RFC 3168 that a packet has or gets */
} bq_addr;

static int bq_addr_to_sockaddr(const bq_addr *a, struct sockaddr_storage *ss, socklen_t *out_len) {
    memset(ss, 0, sizeof(*ss));
    if (a->family == 4) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)ss;
        s4->sin_family = AF_INET;
        s4->sin_port = htons(a->port);
        memcpy(&s4->sin_addr, a->ip, 4);
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
        s4->sin_len = (uint8_t)sizeof(struct sockaddr_in);
#endif
        *out_len = (socklen_t)sizeof(struct sockaddr_in);
        return 0;
    } else if (a->family == 6) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)ss;
        s6->sin6_family = AF_INET6;
        s6->sin6_port = htons(a->port);
        s6->sin6_scope_id = a->scope_id;
        memcpy(&s6->sin6_addr, a->ip, 16);
#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
        s6->sin6_len = (uint8_t)sizeof(struct sockaddr_in6);
#endif
        *out_len = (socklen_t)sizeof(struct sockaddr_in6);
        return 0;
    }
    return -1;
}

static void bq_sockaddr_to_addr(const struct sockaddr *sa, socklen_t salen, bq_addr *out) {
    memset(out, 0, sizeof(*out));
    if (!sa || salen < (socklen_t)sizeof(struct sockaddr)) return;
    if (sa->sa_family == AF_INET && salen >= (socklen_t)sizeof(struct sockaddr_in)) {
        struct sockaddr_in s4;
        memcpy(&s4, sa, sizeof(s4));
        out->family = 4;
        out->port = ntohs(s4.sin_port);
        memcpy(out->ip, &s4.sin_addr, 4);
    } else if (sa->sa_family == AF_INET6 && salen >= (socklen_t)sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 s6;
        memcpy(&s6, sa, sizeof(s6));
        out->family = 6;
        out->port = ntohs(s6.sin6_port);
        out->scope_id = s6.sin6_scope_id;
        memcpy(out->ip, &s6.sin6_addr, 16);
    }
}

/* Who is at the other end of a TCP connection. */
int32_t bquic_peer_of_fd(int32_t fd, bq_addr *out) {
    if (!out) return BQ_ERR_INVALID_ARG;
    memset(out, 0, sizeof(*out));
    struct sockaddr_storage ss;
    socklen_t len = sizeof(ss);
    if (getpeername(fd, (struct sockaddr *)&ss, &len) != 0) return BQ_ERR_INVALID_STATE;
    bq_sockaddr_to_addr((const struct sockaddr *)&ss, len, out);
    return out->family != 0 ? BQ_OK : BQ_ERR_INVALID_STATE;
}

/* No packet is cut in pieces on its way, so that a long one arrives only where the path takes it whole. As far as
 * the system can: without it packets still arrive, in pieces. */
void bquic_whole_udp_fd(int32_t fd) {
    int on = 1;
#if defined(__APPLE__)
    (void)setsockopt(fd, IPPROTO_IP, IP_DONTFRAG, &on, sizeof(on));
    (void)setsockopt(fd, IPPROTO_IPV6, IPV6_DONTFRAG, &on, sizeof(on));
#elif defined(__linux__)
    /* PROBE: the kernel's own idea of the path, which anyone's ICMP could shrink, is not asked. */
    on = IP_PMTUDISC_PROBE;
    (void)setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &on, sizeof(on));
    on = IPV6_PMTUDISC_PROBE;
    (void)setsockopt(fd, IPPROTO_IPV6, IPV6_MTU_DISCOVER, &on, sizeof(on));
#else
    (void)fd; (void)on;
#endif
}

int32_t bquic_tune_udp_fd(int32_t fd, uint32_t buf_bytes) {
    if (fd < 0) return BQ_ERR_INVALID_ARG;
    int on = 1;
    (void)setsockopt(fd, IPPROTO_IP, IP_RECVTOS, &on, sizeof(on));
    (void)setsockopt(fd, IPPROTO_IPV6, IPV6_RECVTCLASS, &on, sizeof(on));
    (void)setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &on, sizeof(on));
    (void)setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof(on));
#ifdef __linux__
    /* Packets that came one after the other and are alike are handed over as one piece, for bquic_udp_recv_batch to cut. */
    (void)setsockopt(fd, IPPROTO_UDP, UDP_GRO, &on, sizeof(on));
#endif
    int sz = (buf_bytes > (uint32_t)INT_MAX) ? INT_MAX : (int)buf_bytes;
    /* Best-effort kernel socket buffer sizing; fall back gracefully if capped by OS sysctl. */
    while (sz >= 262144) {
        int r1 = setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, (socklen_t)sizeof(sz));
        int r2 = setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, (socklen_t)sizeof(sz));
        if (r1 == 0 && r2 == 0) return BQ_OK;
        sz /= 2;
    }
    return BQ_OK;
}

/* A UDP socket on the same port as `fd` that talks with `remote` only: the system finds the way once and not for each
 * packet. What `remote` sends comes in there, all else still at `fd`. -1 where it can't be had: `fd` does it all then.
 *
 * It is bound to one address, never to all of them: macOS keeps other users away from a port only if one of the two
 * sockets names an address (in_pcbbind in XNU's bsd/netinet/in_pcb.c). `fd` takes SO_REUSEPORT only while this binds,
 * and only if it names an address itself. */
int32_t bquic_udp_beside(int32_t fd, const bq_addr *remote) {
#ifdef __APPLE__
    struct sockaddr_storage to;
    struct sockaddr_in at;
    socklen_t to_len = 0, len = sizeof(at);
    if (!remote || bq_addr_to_sockaddr(remote, &to, &to_len) != 0 || to.ss_family != AF_INET) return -1;
    if (getsockname(fd, (struct sockaddr *)&at, &len) != 0 || at.sin_family != AF_INET || at.sin_port == 0) return -1;
    int on = 1, off = 0;
    int all = at.sin_addr.s_addr == htonl(INADDR_ANY);
    if (all) {
        /* The address that packets to `remote` leave from. */
        struct sockaddr_in me;
        len = sizeof(me);
        int way = socket(AF_INET, SOCK_DGRAM, 0);
        if (way < 0) return -1;
        int known = connect(way, (struct sockaddr *)&to, to_len) == 0 && getsockname(way, (struct sockaddr *)&me, &len) == 0;
        close(way);
        if (!known || me.sin_addr.s_addr == htonl(INADDR_ANY)) return -1;
        at.sin_addr = me.sin_addr;
    }
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    int ok = fcntl(s, F_SETFD, FD_CLOEXEC) == 0 && fcntl(s, F_SETFL, O_NONBLOCK) == 0
        && setsockopt(s, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on)) == 0
        && (all || setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof(on)) == 0);
    ok = ok && bind(s, (struct sockaddr *)&at, sizeof(at)) == 0;
    if (!all) (void)setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &off, sizeof(off));
    if (ok && connect(s, (struct sockaddr *)&to, to_len) == 0) return s;
    close(s);
#else
    (void)fd; (void)remote;
#endif
    return -1;
}

#define BQ_UDP_BATCH_MAX 64u

/* Room for what we ask of the system beside a packet, or tell it: its ECN bits, which of our addresses it came to or leaves
 * from, and for how long the packets of one piece are. They go with each packet, since a socket serves many connections and
 * not every path takes the bits. Of an IPv4 packet at a socket for both, Linux tells the address twice, and the bits last:
 * without room for all of it they are lost. */
typedef union {
    char bytes[2 * CMSG_SPACE(sizeof(int)) + CMSG_SPACE(sizeof(struct in6_pktinfo)) + CMSG_SPACE(sizeof(struct in_pktinfo))];
    struct cmsghdr head;
} bq_notes;

static size_t bq_put_note(bq_notes *n, size_t at, int level, int type, const void *data, size_t len) {
    struct cmsghdr *h = (struct cmsghdr *)(void *)(n->bytes + at);
    h->cmsg_len = CMSG_LEN(len);
    h->cmsg_level = level;
    h->cmsg_type = type;
    memcpy(CMSG_DATA(h), data, len);
    return at + CMSG_SPACE(len);
}

static int bq_is_mapped(const uint8_t *ip) {
    static const uint8_t head[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    return memcmp(ip, head, sizeof(head)) == 0;
}

/* Gives the length, 0 for a packet without. An IPv4 address in IPv6's clothes gets none on macOS, which has no way to. */
static size_t bq_put_notes(bq_notes *n, const bq_addr *remote, const bq_addr *local) {
    int bits = remote->ecn & 3, six = remote->family == 6;
    size_t len = 0;
    memset(n, 0, sizeof(*n));
    if (bits != 0) len = bq_put_note(n, len, six ? IPPROTO_IPV6 : IPPROTO_IP, six ? IPV6_TCLASS : IP_TOS, &bits, sizeof(bits));
    if (local->family == 0 || local->family != remote->family) return len;
#ifdef __APPLE__
    if (six && bq_is_mapped(local->ip)) return len;
#endif
    if (six) {
        struct in6_pktinfo from;
        memset(&from, 0, sizeof(from));
        memcpy(&from.ipi6_addr, local->ip, 16);
        from.ipi6_ifindex = local->scope_id;
        return bq_put_note(n, len, IPPROTO_IPV6, IPV6_PKTINFO, &from, sizeof(from));
    }
    struct in_pktinfo from;
    memset(&from, 0, sizeof(from));
    memcpy(&from.ipi_spec_dst, local->ip, 4);
    return bq_put_note(n, len, IPPROTO_IP, IP_PKTINFO, &from, sizeof(from));
}

/* `n` was all zero before the system wrote to it. `to` stays without a family where it said nothing. Gives how long the
 * packets of a piece are, 0 for a packet by itself. */
static size_t bq_get_notes(const bq_notes *n, bq_addr *from, bq_addr *to) {
    int each = 0;
    memset(to, 0, sizeof(*to));
    for (size_t at = 0; at + CMSG_LEN(0) <= sizeof(n->bytes);) {
        const struct cmsghdr *h = (const struct cmsghdr *)(const void *)(n->bytes + at);
        size_t whole = (size_t)h->cmsg_len;
        if (whole <= CMSG_LEN(0) || whole > sizeof(n->bytes) - at) break;
        size_t len = whole - CMSG_LEN(0);
        const unsigned char *data = CMSG_DATA(h);
        if (h->cmsg_level == IPPROTO_IPV6 && h->cmsg_type == IPV6_TCLASS) {
            int bits = data[0];
            if (len >= sizeof(bits)) memcpy(&bits, data, sizeof(bits));
            from->ecn = (uint8_t)(bits & 3);
        } else if (h->cmsg_level == IPPROTO_IP && (h->cmsg_type == IP_TOS || h->cmsg_type == IP_RECVTOS)) {
            /* One byte. macOS names it after the option. */
            from->ecn = data[0] & 3;
        } else if (h->cmsg_level == IPPROTO_IPV6 && h->cmsg_type == IPV6_PKTINFO && len >= sizeof(struct in6_pktinfo)) {
            struct in6_pktinfo at6;
            memcpy(&at6, data, sizeof(at6));
            to->family = 6;
            memcpy(to->ip, &at6.ipi6_addr, 16);
            /* Only there an address says nothing without its interface. */
            if (IN6_IS_ADDR_LINKLOCAL(&at6.ipi6_addr)) to->scope_id = (uint32_t)at6.ipi6_ifindex;
        } else if (h->cmsg_level == IPPROTO_IP && h->cmsg_type == IP_PKTINFO && len >= sizeof(struct in_pktinfo)) {
            struct in_pktinfo at4;
            memcpy(&at4, data, sizeof(at4));
            to->family = from->family;
            /* In IPv6's clothes, as the sender's comes on such a socket. */
            if (from->family == 6) to->ip[10] = to->ip[11] = 0xff;
            memcpy(to->ip + (from->family == 6 ? 12 : 0), &at4.ipi_addr, 4);
#ifdef __linux__
        } else if (h->cmsg_level == IPPROTO_UDP && h->cmsg_type == UDP_GRO && len >= sizeof(each)) {
            memcpy(&each, data, sizeof(each));
#endif
        }
        at += CMSG_SPACE(len);
    }
    return each > 0 ? (size_t)each : 0;
}

#ifdef __APPLE__
struct bq_msghdr_x {
    void *msg_name;
    socklen_t msg_namelen;
    struct iovec *msg_iov;
    int msg_iovlen;
    void *msg_control;
    socklen_t msg_controllen;
    int msg_flags;
    size_t msg_datalen;
};
/* Private to Apple, so bound weakly: a macOS without them has to start this program all the same. */
extern ssize_t sendmsg_x(int s, const struct bq_msghdr_x *msgp, unsigned int cnt, int flags) __attribute__((weak_import));
extern ssize_t recvmsg_x(int s, struct bq_msghdr_x *msgp, unsigned int cnt, int flags) __attribute__((weak_import));
#endif

/* One call for each packet: where the system has no call for many, or refuses it. Up to the first that fails. Without ECN,
 * which the connection notices and gives up. */
int32_t bquic_udp_send_each(int32_t fd, const bq_addr *remote, const uint8_t *buf, const uint32_t *lens, size_t count, size_t *sent_out) {
    struct sockaddr_storage ss;
    socklen_t slen = 0;
    *sent_out = 0;
    if (remote->family != 0 && bq_addr_to_sockaddr(remote, &ss, &slen) != 0) return BQ_ERR_INVALID_ARG;
    for (size_t i = 0; i < count; i++) {
        ssize_t n = sendto(fd, buf, lens[i], 0, slen ? (const struct sockaddr *)&ss : NULL, slen);
        if (n < 0 && errno == EMSGSIZE) return *sent_out > 0 ? BQ_OK : BQ_ERR_INVALID_ARG;
        if (n < 0) return (*sent_out > 0 || errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS || errno == EINTR) ? BQ_OK : BQ_ERR_INTERNAL;
        buf += lens[i];
        (*sent_out)++;
    }
    return BQ_OK;
}

int32_t bquic_udp_recv_each(int32_t fd, uint8_t *buf, size_t slot_stride, uint32_t *lens_out, bq_addr *addrs_out, size_t max_pkts, size_t *recv_out) {
    for (*recv_out = 0; *recv_out < max_pkts; (*recv_out)++) {
        struct sockaddr_storage from;
        socklen_t flen = (socklen_t)sizeof(from);
        ssize_t n = recvfrom(fd, buf + *recv_out * slot_stride, slot_stride, MSG_DONTWAIT, (struct sockaddr *)&from, &flen);
        /* What came before an error is still good. */
        if (n < 0) return (*recv_out > 0 || errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) ? BQ_OK : BQ_ERR_INTERNAL;
        lens_out[*recv_out] = (uint32_t)n;
        bq_sockaddr_to_addr((const struct sockaddr *)&from, flen, &addrs_out[*recv_out]);
    }
    return BQ_MORE;
}

#ifdef __linux__
/* No UDP packet over IPv4 holds more, nor does a piece. */
#define BQ_PIECE_MAX 65507u

/* How many of the packets can go as one piece, and its length: all as long as the first, only the last may be shorter. */
static size_t bq_piece(const uint32_t *lens, size_t count, size_t *len) {
    size_t n = 1;
    *len = lens[0];
    while (n < count && lens[n] > 0 && lens[n] <= lens[0] && lens[n - 1] == lens[0] && *len + lens[n] <= BQ_PIECE_MAX) *len += lens[n++];
    return n;
}
#endif

int32_t bquic_udp_send_batch(
    int32_t fd,
    const bq_addr *remote,
    const bq_addr *local,
    const uint8_t *buf,
    const uint32_t *lens,
    size_t count,
    size_t *sent_out
) {
    if (fd < 0 || !remote || !local || !buf || !lens || !sent_out) return BQ_ERR_INVALID_ARG;
    *sent_out = 0;
    if (count == 0) return BQ_OK;
    if (count > BQ_UDP_BATCH_MAX) count = BQ_UDP_BATCH_MAX;

    struct sockaddr_storage ss;
    socklen_t slen = 0;
    void *msg_name = NULL;
    if (remote->family != 0) {
        if (bq_addr_to_sockaddr(remote, &ss, &slen) != 0) return BQ_ERR_INVALID_ARG;
        msg_name = &ss;
    }
    bq_notes notes;
    size_t notes_len = bq_put_notes(&notes, remote, local);

#ifdef __APPLE__
    if (!sendmsg_x) return bquic_udp_send_each(fd, remote, buf, lens, count, sent_out);
    struct iovec iovs[BQ_UDP_BATCH_MAX];
    struct bq_msghdr_x hdrs[BQ_UDP_BATCH_MAX];
    size_t off = 0;
    for (size_t i = 0; i < count; i++) {
        iovs[i].iov_base = (void *)(buf + off);
        iovs[i].iov_len = lens[i];
        memset(&hdrs[i], 0, sizeof(hdrs[i]));
        hdrs[i].msg_name = msg_name;
        hdrs[i].msg_namelen = slen;
        hdrs[i].msg_iov = &iovs[i];
        hdrs[i].msg_iovlen = 1;
        hdrs[i].msg_control = notes_len ? &notes : NULL;
        hdrs[i].msg_controllen = (socklen_t)notes_len;
        off += lens[i];
    }
    ssize_t n = sendmsg_x(fd, hdrs, (unsigned int)count, 0);
    if (n < 0) {
        if (errno == ENOSYS || errno == EINVAL) return bquic_udp_send_each(fd, remote, buf, lens, count, sent_out);
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS || errno == EINTR) {
            return BQ_OK;
        }
        /* Too long for the path, which says nothing about the socket. */
        return errno == EMSGSIZE ? BQ_ERR_INVALID_ARG : BQ_ERR_INTERNAL;
    }
    *sent_out = (size_t)n;
    return BQ_OK;
#elif defined(__linux__)
    size_t whole = 0, alike = bq_piece(lens, count, &whole);
    if (alike > 1) {
        /* One way through the system for all of them. It cuts them apart at the end, or the network card does. */
        bq_notes with = notes;
        uint16_t each = (uint16_t)lens[0];
        struct iovec iov = { .iov_base = (void *)buf, .iov_len = whole };
        struct msghdr piece;
        memset(&piece, 0, sizeof(piece));
        piece.msg_name = msg_name;
        piece.msg_namelen = slen;
        piece.msg_iov = &iov;
        piece.msg_iovlen = 1;
        piece.msg_control = &with;
        piece.msg_controllen = bq_put_note(&with, notes_len, IPPROTO_UDP, UDP_SEGMENT, &each, sizeof(each));
        if (sendmsg(fd, &piece, MSG_DONTWAIT) >= 0) {
            *sent_out = alike;
            return BQ_OK;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS || errno == EINTR) return BQ_OK;
        /* An old system, a card or a tunnel that cannot, or a path for shorter packets: then each by itself.
         * note: it is asked again for the next piece, at the price of one call. */
    }
    struct iovec iovs[BQ_UDP_BATCH_MAX];
    struct mmsghdr hdrs[BQ_UDP_BATCH_MAX];
    size_t off = 0;
    for (size_t i = 0; i < count; i++) {
        iovs[i].iov_base = (void *)(buf + off);
        iovs[i].iov_len = lens[i];
        memset(&hdrs[i], 0, sizeof(hdrs[i]));
        hdrs[i].msg_hdr.msg_name = msg_name;
        hdrs[i].msg_hdr.msg_namelen = slen;
        hdrs[i].msg_hdr.msg_iov = &iovs[i];
        hdrs[i].msg_hdr.msg_iovlen = 1;
        hdrs[i].msg_hdr.msg_control = notes_len ? &notes : NULL;
        hdrs[i].msg_hdr.msg_controllen = notes_len;
        off += lens[i];
    }
    int n = sendmmsg(fd, hdrs, (unsigned int)count, MSG_DONTWAIT);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS || errno == EINTR) {
            return BQ_OK;
        }
        return BQ_ERR_INTERNAL;
    }
    *sent_out = (size_t)n;
    return BQ_OK;
#else
    return bquic_udp_send_each(fd, remote, buf, lens, count, sent_out);
#endif
}

#ifdef __linux__
/* The room for a piece, of which none is lost then, and into how many packets Linux lets one be cut (UDP_MAX_SEGMENTS). */
#define BQ_PIECE_ROOM 65536u
#define BQ_PIECE_PKTS 128u
#endif

/* Packet i has `lens_out[i]` bytes at `starts_out[i]` in `buf`. BQ_MORE: all the room was used, so there may be more.
 * `slot_stride` is the room for one packet; on Linux each place takes BQ_PIECE_ROOM instead, and BQ_PIECE_PKTS of `max_pkts`. */
int32_t bquic_udp_recv_batch(
    int32_t fd,
    uint8_t *buf,
    size_t buf_len,
    size_t slot_stride,
    uint32_t *lens_out,
    uint64_t *starts_out,
    bq_addr *addrs_out,
    bq_addr *locals_out,
    size_t max_pkts,
    size_t *recv_out
) {
    if (fd < 0 || !buf || slot_stride == 0 || !lens_out || !starts_out || !addrs_out || !locals_out || !recv_out) {
        return BQ_ERR_INVALID_ARG;
    }
    *recv_out = 0;
#ifdef __linux__
    size_t most = max_pkts;
    slot_stride = BQ_PIECE_ROOM;
    max_pkts /= BQ_PIECE_PKTS;
#endif
    if (max_pkts > buf_len / slot_stride) max_pkts = buf_len / slot_stride;
    if (max_pkts == 0) return BQ_ERR_INVALID_ARG;
    if (max_pkts > BQ_UDP_BATCH_MAX) max_pkts = BQ_UDP_BATCH_MAX;
#ifndef __linux__
    /* For where only `recv_each` is to be had. */
    memset(locals_out, 0, max_pkts * sizeof(*locals_out));
    for (size_t i = 0; i < max_pkts; i++) starts_out[i] = i * slot_stride;
#endif

    struct sockaddr_storage addrs[BQ_UDP_BATCH_MAX];
    struct iovec iovs[BQ_UDP_BATCH_MAX];
    bq_notes notes[BQ_UDP_BATCH_MAX];
    memset(notes, 0, max_pkts * sizeof(notes[0]));

#ifdef __APPLE__
    if (!recvmsg_x) return bquic_udp_recv_each(fd, buf, slot_stride, lens_out, addrs_out, max_pkts, recv_out);
    struct bq_msghdr_x hdrs[BQ_UDP_BATCH_MAX];
    for (size_t i = 0; i < max_pkts; i++) {
        iovs[i].iov_base = buf + i * slot_stride;
        iovs[i].iov_len = slot_stride;
        memset(&hdrs[i], 0, sizeof(hdrs[i]));
        hdrs[i].msg_name = &addrs[i];
        hdrs[i].msg_namelen = (socklen_t)sizeof(addrs[i]);
        hdrs[i].msg_iov = &iovs[i];
        hdrs[i].msg_iovlen = 1;
        hdrs[i].msg_control = &notes[i];
        hdrs[i].msg_controllen = (socklen_t)sizeof(notes[i]);
    }
    ssize_t n = recvmsg_x(fd, hdrs, (unsigned int)max_pkts, MSG_DONTWAIT);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return BQ_OK;
        if (errno == ENOSYS || errno == EINVAL) return bquic_udp_recv_each(fd, buf, slot_stride, lens_out, addrs_out, max_pkts, recv_out);
        return BQ_ERR_INTERNAL;
    }
    for (ssize_t i = 0; i < n; i++) {
        lens_out[i] = (uint32_t)hdrs[i].msg_datalen;
        bq_sockaddr_to_addr((const struct sockaddr *)&addrs[i], hdrs[i].msg_namelen, &addrs_out[i]);
        (void)bq_get_notes(&notes[i], &addrs_out[i], &locals_out[i]);
    }
    *recv_out = (size_t)n;
    return (size_t)n == max_pkts ? BQ_MORE : BQ_OK;
#elif defined(__linux__)
    struct mmsghdr hdrs[BQ_UDP_BATCH_MAX];
    for (size_t i = 0; i < max_pkts; i++) {
        iovs[i].iov_base = buf + i * slot_stride;
        iovs[i].iov_len = slot_stride;
        memset(&hdrs[i], 0, sizeof(hdrs[i]));
        hdrs[i].msg_hdr.msg_name = &addrs[i];
        hdrs[i].msg_hdr.msg_namelen = (socklen_t)sizeof(addrs[i]);
        hdrs[i].msg_hdr.msg_iov = &iovs[i];
        hdrs[i].msg_hdr.msg_iovlen = 1;
        hdrs[i].msg_hdr.msg_control = &notes[i];
        hdrs[i].msg_hdr.msg_controllen = sizeof(notes[i]);
    }
    int n = recvmmsg(fd, hdrs, (unsigned int)max_pkts, MSG_DONTWAIT, NULL);
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return BQ_OK;
        return BQ_ERR_INTERNAL;
    }
    size_t got = 0;
    for (size_t i = 0; i < (size_t)n && got < most; i++) {
        bq_addr from, to;
        bq_sockaddr_to_addr((const struct sockaddr *)&addrs[i], hdrs[i].msg_hdr.msg_namelen, &from);
        size_t len = hdrs[i].msg_len, each = bq_get_notes(&notes[i], &from, &to), at = 0;
        if (each == 0) each = len;
        /* An empty packet is one too. */
        do {
            starts_out[got] = i * slot_stride + at;
            lens_out[got] = (uint32_t)(len - at < each ? len - at : each);
            addrs_out[got] = from;
            locals_out[got++] = to;
            at += each;
        } while (at < len && got < most);
    }
    *recv_out = got;
    return (size_t)n == max_pkts ? BQ_MORE : BQ_OK;
#else
    return bquic_udp_recv_each(fd, buf, slot_stride, lens_out, addrs_out, max_pkts, recv_out);
#endif
}
