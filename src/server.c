/* ══════════════════════════════════════════════════════════════════
 *  server.c — Server mode: listens for encrypted client packets,
 *             forwards plaintext to TUN; reads TUN and broadcasts
 *             encrypted packets back to all known peers.
 *
 *  Bugs fixed vs v1.0:
 *    - UDP socket fd leaked on bind() failure → now closed before return
 *    - UDP socket fd leaked on tun_alloc/configure failure → same fix
 *    - malloc() result not checked before use → added NULL guard + abort
 * ══════════════════════════════════════════════════════════════════ */
#include "tomato.h"

/* ── Helpers ────────────────────────────────────────────────────── */

/* Close both fds and return -1 (used in error paths). */
static int server_cleanup_and_fail(tomato_ctx_t *ctx, const char *msg)
{
    if (msg) log_msg(ctx, LOG_ERROR, "%s", msg);
    if (ctx->udp_fd >= 0) { close(ctx->udp_fd); ctx->udp_fd = -1; }
    if (ctx->tun_fd >= 0) { close(ctx->tun_fd); ctx->tun_fd = -1; }
    return -1;
}

/* ── Peer table ─────────────────────────────────────────────────── */

static peer_t *peer_get_or_add(tomato_ctx_t *ctx, struct sockaddr_in *addr)
{
    pthread_mutex_lock(&ctx->peer_lock);

    for (int i = 0; i < ctx->peer_count; i++) {
        peer_t *p = &ctx->peers[i];
        if (p->active &&
            p->addr.sin_addr.s_addr == addr->sin_addr.s_addr &&
            p->addr.sin_port        == addr->sin_port) {
            p->last_seen = time(NULL);
            pthread_mutex_unlock(&ctx->peer_lock);
            return p;
        }
    }

    if (ctx->peer_count < MAX_PEERS) {
        peer_t *p = &ctx->peers[ctx->peer_count++];
        memcpy(&p->addr, addr, sizeof(*addr));
        p->last_seen = time(NULL);
        p->active    = 1;
        pthread_mutex_unlock(&ctx->peer_lock);
        return p;
    }

    pthread_mutex_unlock(&ctx->peer_lock);
    return NULL;
}

/* ── TUN → UDP forwarding thread ───────────────────────────────── */

typedef struct { tomato_ctx_t *ctx; } tun2udp_arg_t;

static void *server_tun2udp(void *arg)
{
    tomato_ctx_t *ctx = ((tun2udp_arg_t *)arg)->ctx;
    free(arg);

    uint8_t plain[BUFFER_SIZE];
    uint8_t wire[MAX_PACKET_SIZE];
    ssize_t nread;
    int     wire_len;

    log_msg(ctx, LOG_INFO, "[server] TUN→UDP thread started");

    while (ctx->running) {
        nread = read(ctx->tun_fd, plain, sizeof(plain));
        if (nread <= 0) {
            if (!ctx->running) break;
            if (errno == EINTR) continue;
            log_msg(ctx, LOG_WARN, "[server] TUN read error: %s", strerror(errno));
            continue;
        }

        pthread_mutex_lock(&ctx->peer_lock);
        for (int i = 0; i < ctx->peer_count; i++) {
            peer_t *p = &ctx->peers[i];
            if (!p->active) continue;

            wire_len = packet_encode(&ctx->crypto, plain, (int)nread,
                                     wire, (int)sizeof(wire));
            if (wire_len < 0) continue;

            if (sendto(ctx->udp_fd, wire, (size_t)wire_len, 0,
                       (struct sockaddr *)&p->addr, sizeof(p->addr)) < 0)
                log_msg(ctx, LOG_WARN, "[server] sendto peer: %s",
                        strerror(errno));
        }
        pthread_mutex_unlock(&ctx->peer_lock);
    }

    log_msg(ctx, LOG_INFO, "[server] TUN→UDP thread exiting");
    return NULL;
}

/* ── Main server entry point ────────────────────────────────────── */

int server_run(tomato_ctx_t *ctx)
{
    struct sockaddr_in bind_addr, peer_addr;
    socklen_t peer_len;
    uint8_t   wire[MAX_PACKET_SIZE];
    uint8_t   plain[BUFFER_SIZE];
    ssize_t   nrecv;
    int       plain_len;
    pthread_t tun2udp_tid;
    int       opt = 1;

    ctx->udp_fd = -1;
    ctx->tun_fd = -1;

    /* ── UDP socket ─────────────────────────────────────────────── */
    ctx->udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (ctx->udp_fd < 0) {
        perror("socket");
        return -1;
    }

    setsockopt(ctx->udp_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&bind_addr, 0, sizeof(bind_addr));
    bind_addr.sin_family      = AF_INET;
    bind_addr.sin_addr.s_addr = INADDR_ANY;
    bind_addr.sin_port        = htons(TOMATO_PORT);

    if (bind(ctx->udp_fd,
             (struct sockaddr *)&bind_addr, sizeof(bind_addr)) < 0) {
        perror("bind");
        /* FIX: close udp_fd before returning (was leaked in v1.0) */
        return server_cleanup_and_fail(ctx, NULL);
    }

    log_msg(ctx, LOG_INFO, "[server] Listening on UDP port %d", TOMATO_PORT);

    /* ── TUN interface ──────────────────────────────────────────── */
    /* FIX: close udp_fd on any TUN failure (was leaked in v1.0) */
    if (tun_alloc(ctx) < 0)
        return server_cleanup_and_fail(ctx, "[server] tun_alloc failed");

    if (tun_configure(ctx) < 0)
        return server_cleanup_and_fail(ctx, "[server] tun_configure failed");

    log_msg(ctx, LOG_INFO, "[server] TUN %s up  (local %s  peer %s)",
            ctx->tun_dev, ctx->tun_ip, ctx->tun_peer);

    /* ── TUN→UDP thread ─────────────────────────────────────────── */
    /* FIX: check malloc() result before dereferencing (was NULL-deref in v1.0) */
    tun2udp_arg_t *a = malloc(sizeof(*a));
    if (!a) {
        return server_cleanup_and_fail(ctx, "[server] malloc failed");
    }
    a->ctx = ctx;
    pthread_create(&tun2udp_tid, NULL, server_tun2udp, a);

    /* ── Main loop: UDP → TUN ───────────────────────────────────── */
    while (ctx->running) {
        fd_set rfds;
        struct timeval tv;

        FD_ZERO(&rfds);
        FD_SET(ctx->udp_fd, &rfds);
        tv.tv_sec  = 1;
        tv.tv_usec = 0;

        int sel = select(ctx->udp_fd + 1, &rfds, NULL, NULL, &tv);
        if (sel < 0) {
            if (errno == EINTR) continue;
            log_msg(ctx, LOG_ERROR, "[server] select: %s", strerror(errno));
            break;
        }
        if (sel == 0) continue;   /* timeout — check ctx->running */

        peer_len = sizeof(peer_addr);
        nrecv = recvfrom(ctx->udp_fd, wire, sizeof(wire), 0,
                         (struct sockaddr *)&peer_addr, &peer_len);
        if (nrecv <= 0) {
            if (errno == EINTR) continue;
            log_msg(ctx, LOG_WARN, "[server] recvfrom: %s", strerror(errno));
            continue;
        }

        peer_t *p = peer_get_or_add(ctx, &peer_addr);
        if (!p) {
            log_msg(ctx, LOG_WARN,
                    "[server] Peer table full (%d peers), dropping packet",
                    MAX_PEERS);
            continue;
        }

        log_msg(ctx, LOG_DEBUG, "[server] %zd bytes from %s:%d",
                nrecv, inet_ntoa(peer_addr.sin_addr),
                ntohs(peer_addr.sin_port));

        plain_len = packet_decode(&ctx->crypto, wire, (int)nrecv,
                                  plain, (int)sizeof(plain));
        if (plain_len < 0) {
            log_msg(ctx, LOG_WARN,
                    "[server] Auth failed from %s — packet dropped",
                    inet_ntoa(peer_addr.sin_addr));
            continue;
        }

        if (write(ctx->tun_fd, plain, (size_t)plain_len) < 0)
            log_msg(ctx, LOG_WARN, "[server] TUN write: %s", strerror(errno));
    }

    /* ── Shutdown ───────────────────────────────────────────────── */
    pthread_join(tun2udp_tid, NULL);
    close(ctx->udp_fd); ctx->udp_fd = -1;
    close(ctx->tun_fd); ctx->tun_fd = -1;
    return 0;
}
