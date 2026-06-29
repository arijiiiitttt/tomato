#ifndef TOMATO_H
#define TOMATO_H

/* ══════════════════════════════════════════════════════════════════
 *  tomato.h  —  Shared types, constants, and prototypes
 *  Supports: Linux, macOS (compile+run), Windows (compile+stub)
 * ══════════════════════════════════════════════════════════════════ */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <time.h>
#include <errno.h>
#include <signal.h>

/* ── Platform detection ─────────────────────────────────────────── */
#if defined(_WIN32) || defined(_WIN64)
  #define PLATFORM_WINDOWS 1
#elif defined(__APPLE__) && defined(__MACH__)
  #define PLATFORM_MACOS 1
  #define PLATFORM_UNIX  1
#elif defined(__linux__)
  #define PLATFORM_LINUX 1
  #define PLATFORM_UNIX  1
#else
  #error "Unsupported platform"
#endif

/* ── POSIX / network headers ────────────────────────────────────── */
#ifdef PLATFORM_UNIX
  #include <unistd.h>
  #include <fcntl.h>
  #include <pthread.h>
  #include <sys/types.h>
  #include <sys/socket.h>
  #include <sys/ioctl.h>
  #include <sys/select.h>
  #include <net/if.h>
  #include <netinet/in.h>
  #include <arpa/inet.h>

  #ifdef PLATFORM_LINUX
    #include <linux/if_tun.h>
  #endif
  #ifdef PLATFORM_MACOS
    #include <sys/kern_control.h>
    #include <sys/sys_domain.h>
    #include <net/if_utun.h>
  #endif
#endif

#ifdef PLATFORM_WINDOWS
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  #pragma comment(lib, "ws2_32.lib")
  typedef HANDLE pthread_t;
  typedef CRITICAL_SECTION pthread_mutex_t;
  #define pthread_mutex_init(m,a)   InitializeCriticalSection(m)
  #define pthread_mutex_lock(m)     EnterCriticalSection(m)
  #define pthread_mutex_unlock(m)   LeaveCriticalSection(m)
  #define pthread_mutex_destroy(m)  DeleteCriticalSection(m)
  typedef int ssize_t;
  #define sleep(s) Sleep((s)*1000)
#endif

/* OpenSSL */
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>

/* ── Constants ──────────────────────────────────────────────────── */
#define TOMATO_VERSION        "1.1.0"
#define TOMATO_PORT           5555
#define MTU                   1400
#define BUFFER_SIZE           2048
#define MAX_PEERS             64

/* Crypto */
#define AES_KEY_SIZE          32    /* AES-256 */
#define AES_IV_SIZE           16
#define HMAC_SIZE             32    /* SHA-256 HMAC */
#define SALT_SIZE             16
#define PBKDF2_ITERATIONS     100000

/* Wire format magic: "TMTO" */
#define MAGIC                 0x544D544Fu

/* Max wire packet: header + AES block padding */
#define MAX_PACKET_SIZE       (sizeof(tomato_hdr_t) + BUFFER_SIZE + AES_IV_SIZE + 32)

/* Roles */
#define MODE_SERVER           0
#define MODE_CLIENT           1

/* Log levels */
#define LOG_INFO              0
#define LOG_WARN              1
#define LOG_ERROR             2
#define LOG_DEBUG             3

/* TUN device name (Linux uses fixed name; macOS auto-assigns utunN) */
#ifdef PLATFORM_LINUX
  #define TUN_DEVICE          "tomato0"
#elif defined(PLATFORM_MACOS)
  #define TUN_DEVICE          "utun9"   /* advisory; kernel may choose differently */
#else
  #define TUN_DEVICE          "tomato0"
#endif

/* ── Wire packet header (packed, big-endian on wire) ───────────── */
typedef struct __attribute__((packed)) {
    uint32_t magic;               /* MAGIC constant                */
    uint16_t payload_len;         /* length of ciphertext          */
    uint8_t  iv[AES_IV_SIZE];     /* random AES-CBC IV per packet  */
    uint8_t  hmac[HMAC_SIZE];     /* HMAC-SHA256(IV || ciphertext) */
} tomato_hdr_t;

/* ── Crypto context ─────────────────────────────────────────────── */
typedef struct {
    uint8_t key[AES_KEY_SIZE];
    uint8_t salt[SALT_SIZE];
} crypto_ctx_t;

/* ── Peer entry (server keeps one per connected client) ─────────── */
typedef struct {
    struct sockaddr_in addr;
    time_t             last_seen;
    int                active;
} peer_t;

/* ── Main VPN context ───────────────────────────────────────────── */
typedef struct {
    int          mode;
    int          tun_fd;
    int          udp_fd;
    crypto_ctx_t crypto;

    peer_t          peers[MAX_PEERS];
    int             peer_count;
    pthread_mutex_t peer_lock;

    struct sockaddr_in server_addr;   /* client-only */

    char  tun_ip[INET_ADDRSTRLEN];
    char  tun_peer[INET_ADDRSTRLEN];
    char  tun_dev[IFNAMSIZ];          /* actual device name after alloc */

    volatile int running;
    int          log_level;
} tomato_ctx_t;

/* ── Prototypes ─────────────────────────────────────────────────── */

/* tun.c */
int  tun_alloc(tomato_ctx_t *ctx);
int  tun_configure(tomato_ctx_t *ctx);

/* crypto.c */
int  crypto_derive_key(crypto_ctx_t *ctx, const char *password,
                        const uint8_t *salt);
int  crypto_encrypt(crypto_ctx_t *ctx,
                    const uint8_t *plain,  int plain_len,
                    uint8_t *iv_out, uint8_t *cipher_out);
int  crypto_decrypt(crypto_ctx_t *ctx,
                    const uint8_t *iv, const uint8_t *cipher, int cipher_len,
                    uint8_t *plain_out);
void crypto_hmac(crypto_ctx_t *ctx,
                 const uint8_t *data, int len, uint8_t *hmac_out);
int  crypto_verify_hmac(crypto_ctx_t *ctx,
                         const uint8_t *data, int len,
                         const uint8_t *expected);

/* packet.c */
int  packet_encode(crypto_ctx_t *ctx,
                   const uint8_t *payload, int payload_len,
                   uint8_t *out, int out_size);
int  packet_decode(crypto_ctx_t *ctx,
                   const uint8_t *in, int in_len,
                   uint8_t *payload_out, int out_size);

/* server.c */
int  server_run(tomato_ctx_t *ctx);

/* client.c */
int  client_run(tomato_ctx_t *ctx);

/* util.c */
void log_msg(tomato_ctx_t *ctx, int level, const char *fmt, ...);
void print_banner(void);
void print_usage(const char *prog);
int  parse_args(int argc, char **argv,
                tomato_ctx_t *ctx, char *password, char *remote_host);

#endif /* TOMATO_H */
