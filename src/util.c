/* ══════════════════════════════════════════════════════════════════
 *  util.c — Logging, banner, and argument parsing
 *
 *  Bugs fixed vs v1.0:
 *    - strncpy(dst, src, INET_ADDRSTRLEN) where dst size == bound
 *      → replaced with snprintf() to guarantee NUL-termination
 * ══════════════════════════════════════════════════════════════════ */
#include "tomato.h"

/* ── Logging ────────────────────────────────────────────────────── */

static const char *level_str[] = { "INFO", "WARN", "ERROR", "DEBUG" };
static const char *level_col[] = {
    "\033[32m",   /* INFO  = green  */
    "\033[33m",   /* WARN  = yellow */
    "\033[31m",   /* ERROR = red    */
    "\033[36m"    /* DEBUG = cyan   */
};
#define COL_RESET "\033[0m"

void log_msg(tomato_ctx_t *ctx, int level, const char *fmt, ...)
{
    va_list ap;
    char ts[20];
    time_t now;
    struct tm *t;

    if (ctx && level > ctx->log_level) return;
    if (level < 0 || level > LOG_DEBUG) return;

    now = time(NULL);
    t   = localtime(&now);
    strftime(ts, sizeof(ts), "%H:%M:%S", t);

    fprintf(stderr, "%s[%s]%s [%s] ",
            level_col[level], level_str[level], COL_RESET, ts);

    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);

    fprintf(stderr, "\n");
}

/* ── Banner ─────────────────────────────────────────────────────── */

void print_banner(void)
{
    printf("\n");
    printf("  \033[31m████████╗ ██████╗ ███╗   ███╗ █████╗ ████████╗ ██████╗ \033[0m\n");
    printf("  \033[31m╚══██╔══╝██╔═══██╗████╗ ████║██╔══██╗╚══██╔══╝██╔═══██╗\033[0m\n");
    printf("  \033[31m   ██║   ██║   ██║██╔████╔██║███████║   ██║   ██║   ██║\033[0m\n");
    printf("  \033[31m   ██║   ██║   ██║██║╚██╔╝██║██╔══██║   ██║   ██║   ██║\033[0m\n");
    printf("  \033[31m   ██║   ╚██████╔╝██║ ╚═╝ ██║██║  ██║   ██║   ╚██████╔╝\033[0m\n");
    printf("  \033[31m   ╚═╝    ╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═╝   ╚═╝    ╚═════╝ \033[0m\n");
    printf("  \033[90mTomato VPN v%s  —  AES-256-CBC + HMAC-SHA256 over UDP\033[0m\n",
           TOMATO_VERSION);
#ifdef PLATFORM_LINUX
    printf("  \033[90mPlatform: Linux\033[0m\n\n");
#elif defined(PLATFORM_MACOS)
    printf("  \033[90mPlatform: macOS\033[0m\n\n");
#elif defined(PLATFORM_WINDOWS)
    printf("  \033[90mPlatform: Windows (TUN stub)\033[0m\n\n");
#endif
}

/* ── Usage ──────────────────────────────────────────────────────── */

void print_usage(const char *prog)
{
    printf("Usage:\n");
    printf("  Server:  sudo %s -s -p <password> [-a <tun_ip>] [-r <peer_ip>] [-d]\n", prog);
    printf("  Client:  sudo %s -c <server_ip> -p <password>"
           " [-a <tun_ip>] [-r <peer_ip>] [-d]\n", prog);
    printf("\nOptions:\n");
    printf("  -s          Run as server\n");
    printf("  -c <ip>     Run as client, connect to <server_ip>\n");
    printf("  -p <pass>   Shared password (required)\n");
    printf("  -a <ip>     Local TUN IP  (default: server=10.0.0.1 / client=10.0.0.2)\n");
    printf("  -r <ip>     Peer TUN IP   (default: server=10.0.0.2 / client=10.0.0.1)\n");
    printf("  -d          Enable debug logging\n");
    printf("  -h          Show this help\n");
    printf("\nExamples:\n");
    printf("  Server:  sudo ./tomato -s -p mysecret\n");
    printf("  Client:  sudo ./tomato -c 203.0.113.5 -p mysecret\n\n");
}

/* ── Safe string copy helper ────────────────────────────────────── */
/* FIX: replaces strncpy(dst, src, INET_ADDRSTRLEN) which does not
        guarantee NUL-termination when len == dest size.              */
static void safe_copy_ip(char *dst, const char *src)
{
    snprintf(dst, INET_ADDRSTRLEN, "%s", src);
}

/* ── Argument parser ────────────────────────────────────────────── */

int parse_args(int argc, char **argv,
               tomato_ctx_t *ctx,
               char *password, char *remote_host)
{
    int opt;
    int has_mode = 0, has_pass = 0;

    ctx->mode      = -1;
    ctx->log_level = LOG_INFO;
    safe_copy_ip(ctx->tun_ip,   "0.0.0.0");
    safe_copy_ip(ctx->tun_peer, "0.0.0.0");

    while ((opt = getopt(argc, argv, "sc:p:a:r:dh")) != -1) {
        switch (opt) {
        case 's':
            ctx->mode = MODE_SERVER;
            has_mode  = 1;
            if (strcmp(ctx->tun_ip,   "0.0.0.0") == 0)
                safe_copy_ip(ctx->tun_ip,   "10.0.0.1");
            if (strcmp(ctx->tun_peer, "0.0.0.0") == 0)
                safe_copy_ip(ctx->tun_peer, "10.0.0.2");
            break;

        case 'c':
            ctx->mode = MODE_CLIENT;
            has_mode  = 1;
            snprintf(remote_host, 256, "%s", optarg);
            if (strcmp(ctx->tun_ip,   "0.0.0.0") == 0)
                safe_copy_ip(ctx->tun_ip,   "10.0.0.2");
            if (strcmp(ctx->tun_peer, "0.0.0.0") == 0)
                safe_copy_ip(ctx->tun_peer, "10.0.0.1");
            break;

        case 'p':
            snprintf(password, 256, "%s", optarg);
            has_pass = 1;
            break;

        case 'a':
            safe_copy_ip(ctx->tun_ip, optarg);
            break;

        case 'r':
            safe_copy_ip(ctx->tun_peer, optarg);
            break;

        case 'd':
            ctx->log_level = LOG_DEBUG;
            break;

        case 'h':
        default:
            return -1;
        }
    }

    if (!has_mode || !has_pass) return -1;
    return 0;
}
