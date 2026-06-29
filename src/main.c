/* ══════════════════════════════════════════════════════════════════
 *  main.c — Tomato VPN entry point
 *
 *  1. Parse arguments
 *  2. Derive AES-256 key from shared password (PBKDF2-SHA256)
 *  3. Resolve server address (client mode only)
 *  4. Register signal handlers (SIGINT / SIGTERM)
 *  5. Dispatch to server_run() or client_run()
 * ══════════════════════════════════════════════════════════════════ */
#include "tomato.h"

/* Global pointer used by signal handler */
static tomato_ctx_t *g_ctx = NULL;

static void signal_handler(int sig)
{
    (void)sig;
    if (g_ctx) {
        fprintf(stderr, "\n");
        log_msg(g_ctx, LOG_INFO, "Signal received — shutting down...");
        g_ctx->running = 0;
    }
}

int main(int argc, char *argv[])
{
    tomato_ctx_t ctx;
    char password[256]    = {0};
    char remote_host[256] = {0};

    /* Fixed zero-salt for deterministic PBKDF2.
     * Both server and client must arrive at the same AES key from
     * the same password, so we use a shared constant salt.
     * A production system would exchange a random salt during a
     * cryptographic handshake (e.g. ECDH key agreement).          */
    static const uint8_t FIXED_SALT[SALT_SIZE] = {
        0x74, 0x6F, 0x6D, 0x61, 0x74, 0x6F, 0x56, 0x50,
        0x4E, 0x73, 0x61, 0x6C, 0x74, 0x31, 0x32, 0x33
    };  /* ASCII: "tomatoVPNsalt123" */

    memset(&ctx, 0, sizeof(ctx));
    ctx.udp_fd = -1;
    ctx.tun_fd = -1;
    pthread_mutex_init(&ctx.peer_lock, NULL);

    print_banner();

    if (parse_args(argc, argv, &ctx, password, remote_host) < 0) {
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    /* ── Key derivation ─────────────────────────────────────────── */
    if (crypto_derive_key(&ctx.crypto, password, FIXED_SALT) < 0) {
        log_msg(&ctx, LOG_ERROR, "Key derivation failed");
        return EXIT_FAILURE;
    }
    /* Wipe password from memory immediately after use */
    memset(password, 0, sizeof(password));

    /* ── Resolve server address (client only) ───────────────────── */
    if (ctx.mode == MODE_CLIENT) {
        memset(&ctx.server_addr, 0, sizeof(ctx.server_addr));
        ctx.server_addr.sin_family = AF_INET;
        ctx.server_addr.sin_port   = htons(TOMATO_PORT);
        if (inet_pton(AF_INET, remote_host,
                      &ctx.server_addr.sin_addr) != 1) {
            log_msg(&ctx, LOG_ERROR,
                    "Invalid server IP address: %s", remote_host);
            return EXIT_FAILURE;
        }
    }

    /* ── Signal handlers ─────────────────────────────────────────── */
    g_ctx = &ctx;
    signal(SIGINT,  signal_handler);
    signal(SIGTERM, signal_handler);

    /* ── Print config ────────────────────────────────────────────── */
    log_msg(&ctx, LOG_INFO, "Mode      : %s",
            ctx.mode == MODE_SERVER ? "SERVER" : "CLIENT");
    log_msg(&ctx, LOG_INFO, "TUN local : %s", ctx.tun_ip);
    log_msg(&ctx, LOG_INFO, "TUN peer  : %s", ctx.tun_peer);
    log_msg(&ctx, LOG_INFO, "Cipher    : AES-256-CBC");
    log_msg(&ctx, LOG_INFO, "Auth      : HMAC-SHA256");
    log_msg(&ctx, LOG_INFO, "Transport : UDP port %d", TOMATO_PORT);
    log_msg(&ctx, LOG_INFO, "KDF       : PBKDF2-SHA256 (%d rounds)",
            PBKDF2_ITERATIONS);

    /* ── Run ─────────────────────────────────────────────────────── */
    ctx.running = 1;
    int ret;

    if (ctx.mode == MODE_SERVER)
        ret = server_run(&ctx);
    else
        ret = client_run(&ctx);

    pthread_mutex_destroy(&ctx.peer_lock);
    log_msg(&ctx, LOG_INFO, "Tomato VPN stopped. Goodbye.");
    return (ret == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
