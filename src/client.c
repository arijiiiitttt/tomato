/* ══════════════════════════════════════════════════════════════════
 *  client.c — Client mode: reads from TUN, encrypts, sends to server;
 *             receives encrypted replies, decrypts, writes to TUN.
 *
 *  Bugs fixed vs v1.0:
 *    - malloc() result not checked before use → NULL guard added
 *    - UDP socket not closed on TUN setup failure → cleanup helper added
 * ══════════════════════════════════════════════════════════════════ */
#include "tomato.h"

/* ── Cleanup helper ─────────────────────────────────────────────── */

static int client_cleanup_and_fail(tomato_ctx_t *ctx, const char *msg)
{
    if (msg) log_msg(ctx, LOG_ERROR, "%s", msg);
    if (ctx->udp_fd >= 0) { close(ctx->udp_fd); ctx->udp_fd = -1; }
    if (ctx->tun_fd >= 0) { close(ctx->tun_fd); ctx->tun_fd = -1; }
    return -1;
}

/* ── TUN → UDP forwarding thread ───────────────────────────────── */

typedef struct { tomato_ctx_t *ctx; } client_arg_t;

static void *client_tun2udp(void *arg)
{
    tomato_ctx_t *ctx = ((client_arg_t *)arg)->ctx;
    free(arg);

    uint8_t plain[BUFFER_SIZE];
    uint8_t wire[MAX_PACKET_SIZE];
    ssize_t nread;
    int     wire_len;

    log_msg(ctx, LOG_INFO, "[client] TUN→UDP thread started");

    while (ctx->running) {
        nread = read(ctx->tun_fd, plain, sizeof(plain));
        if (nread <= 0) {
            if (!ctx->running) break;
            if (errno == EINTR) continue;
            log_msg(ctx, LOG_WARN, "[client] TUN read: %s", strerror(errno));
            continue;
        }

        wire_len = packet_encode(&ctx->crypto, plain, (int)nread,
                                 wire, (int)sizeof(wire));
        if (wire_len < 0) {
            log_msg(ctx, LOG_WARN, "[client] Encode failed, dropping packet");
            continue;
        }

        if (sendto(ctx->udp_fd, wire, (size_t)wire_len, 0,
                   (struct sockaddr *)&ctx->server_addr,
                   sizeof(ctx->server_addr)) < 0)
            log_msg(ctx, LOG_WARN, "[client] sendto: %s", strerror(errno));
        else
            log_msg(ctx, LOG_DEBUG,
                    "[client] Sent %d encrypted bytes to server", wire_len);
    }

    log_msg(ctx, LOG_INFO, "[client] TUN→UDP thread exiting");
    return NULL;
}

/* ── Main client entry point ────────────────────────────────────── */

int client_run(tomato_ctx_t *ctx)
{
    uint8_t   wire[MAX_PACKET_SIZE];
    uint8_t   plain[BUFFER_SIZE];
    ssize_t   nrecv;
    int       plain_len;
    pthread_t tun2udp_tid;

    ctx->udp_fd = -1;
    ctx->tun_fd = -1;

    /* ── UDP socket ─────────────────────────────────────────────── */
    ctx->udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (ctx->udp_fd < 0) {
        perror("socket");
        return -1;
    }

    log_msg(ctx, LOG_INFO, "[client] Server: %s:%d",
            inet_ntoa(ctx->server_addr.sin_addr), TOMATO_PORT);

    /* ── TUN interface ──────────────────────────────────────────── */
    /* FIX: close udp_fd on failure (was leaked in v1.0) */
    if (tun_alloc(ctx) < 0)
        return client_cleanup_and_fail(ctx, "[client] tun_alloc failed");

    if (tun_configure(ctx) < 0)
        return client_cleanup_and_fail(ctx, "[client] tun_configure failed");

    log_msg(ctx, LOG_INFO, "[client] TUN %s up  (local %s  peer %s)",
            ctx->tun_dev, ctx->tun_ip, ctx->tun_peer);

    /* ── TUN→UDP thread ─────────────────────────────────────────── */
    /* FIX: NULL check on malloc (was unchecked NULL-deref in v1.0) */
    client_arg_t *a = malloc(sizeof(*a));
    if (!a) {
        return client_cleanup_and_fail(ctx, "[client] malloc failed");
    }
    a->ctx = ctx;
    pthread_create(&tun2udp_tid, NULL, client_tun2udp, a);

    /* ── Main loop: UDP → TUN ───────────────────────────────────── */
    while (ctx->running) {
        fd_set rfds;
        struct timeval tv;
        struct sockaddr_in src;
        socklen_t src_len;

        FD_ZERO(&rfds);
        FD_SET(ctx->udp_fd, &rfds);
        tv.tv_sec  = 1;
        tv.tv_usec = 0;

        int sel = select(ctx->udp_fd + 1, &rfds, NULL, NULL, &tv);
        if (sel < 0) {
            if (errno == EINTR) continue;
            log_msg(ctx, LOG_ERROR, "[client] select: %s", strerror(errno));
            break;
        }
        if (sel == 0) continue;

        src_len = sizeof(src);
        nrecv = recvfrom(ctx->udp_fd, wire, sizeof(wire), 0,
                         (struct sockaddr *)&src, &src_len);
        if (nrecv <= 0) {
            if (errno == EINTR) continue;
            log_msg(ctx, LOG_WARN, "[client] recvfrom: %s", strerror(errno));
            continue;
        }

        log_msg(ctx, LOG_DEBUG, "[client] %zd bytes from server", nrecv);

        plain_len = packet_decode(&ctx->crypto, wire, (int)nrecv,
                                  plain, (int)sizeof(plain));
        if (plain_len < 0) {
            log_msg(ctx, LOG_WARN,
                    "[client] Auth failed — packet dropped");
            continue;
        }

        if (write(ctx->tun_fd, plain, (size_t)plain_len) < 0)
            log_msg(ctx, LOG_WARN, "[client] TUN write: %s", strerror(errno));
    }

    /* ── Shutdown ───────────────────────────────────────────────── */
    pthread_join(tun2udp_tid, NULL);
    close(ctx->udp_fd); ctx->udp_fd = -1;
    close(ctx->tun_fd); ctx->tun_fd = -1;
    return 0;
}
