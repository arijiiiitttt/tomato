#include "tomato.h"

#ifdef PLATFORM_LINUX

int tun_alloc(tomato_ctx_t *ctx)
{
    struct ifreq ifr;
    int fd;

    fd = open("/dev/net/tun", O_RDWR);
    if (fd < 0) {
        perror("open /dev/net/tun");
        return -1;
    }

    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    strncpy(ifr.ifr_name, TUN_DEVICE, IFNAMSIZ - 1);

    if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
        perror("ioctl TUNSETIFF");
        close(fd);
        return -1;
    }

    snprintf(ctx->tun_dev, IFNAMSIZ, "%s", ifr.ifr_name);
    ctx->tun_fd = fd;
    return 0;
}

int tun_configure(tomato_ctx_t *ctx)
{
    struct ifreq ifr;
    struct sockaddr_in *sin;
    int sock;

    sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) { perror("socket"); return -1; }

    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", ctx->tun_dev);
    sin = (struct sockaddr_in *)&ifr.ifr_addr;
    sin->sin_family = AF_INET;

    inet_pton(AF_INET, ctx->tun_ip, &sin->sin_addr);
    if (ioctl(sock, SIOCSIFADDR, &ifr) < 0) {
        perror("SIOCSIFADDR"); close(sock); return -1;
    }

    inet_pton(AF_INET, ctx->tun_peer, &sin->sin_addr);
    if (ioctl(sock, SIOCSIFDSTADDR, &ifr) < 0) {
        perror("SIOCSIFDSTADDR"); close(sock); return -1;
    }

    inet_pton(AF_INET, "255.255.255.255", &sin->sin_addr);
    if (ioctl(sock, SIOCSIFNETMASK, &ifr) < 0) {
        perror("SIOCSIFNETMASK"); close(sock); return -1;
    }

    
    ifr.ifr_mtu = MTU;
    if (ioctl(sock, SIOCSIFMTU, &ifr) < 0) {
        perror("SIOCSIFMTU"); close(sock); return -1;
    }

    
    if (ioctl(sock, SIOCGIFFLAGS, &ifr) < 0) {
        perror("SIOCGIFFLAGS"); close(sock); return -1;
    }
    ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
    if (ioctl(sock, SIOCSIFFLAGS, &ifr) < 0) {
        perror("SIOCSIFFLAGS"); close(sock); return -1;
    }

    close(sock);
    return 0;
}

#endif 

#ifdef PLATFORM_MACOS
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#include <net/if_utun.h>
#include <net/route.h>

int tun_alloc(tomato_ctx_t *ctx)
{
    struct sockaddr_ctl addr;
    struct ctl_info info;
    int fd;

    fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) { perror("socket PF_SYSTEM"); return -1; }

    memset(&info, 0, sizeof(info));
    strncpy(info.ctl_name, UTUN_CONTROL_NAME, sizeof(info.ctl_name) - 1);
    if (ioctl(fd, CTLIOCGINFO, &info) < 0) {
        perror("ioctl CTLIOCGINFO"); close(fd); return -1;
    }

    memset(&addr, 0, sizeof(addr));
    addr.sc_len     = sizeof(addr);
    addr.sc_family  = AF_SYSTEM;
    addr.ss_sysaddr = AF_SYS_CONTROL;
    addr.sc_id      = info.ctl_id;
    addr.sc_unit    = 0;   

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("connect utun"); close(fd); return -1;
    }

   
    char devname[IFNAMSIZ];
    socklen_t devname_len = sizeof(devname);
    if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME,
                   devname, &devname_len) < 0) {
        perror("getsockopt UTUN_OPT_IFNAME"); close(fd); return -1;
    }
    strncpy(ctx->tun_dev, devname, IFNAMSIZ - 1);
    ctx->tun_fd = fd;
    return 0;
}

int tun_configure(tomato_ctx_t *ctx)
{
    char cmd[256];


    snprintf(cmd, sizeof(cmd), "ifconfig %s %s %s mtu %d up",
             ctx->tun_dev, ctx->tun_ip, ctx->tun_peer, MTU);
    if (system(cmd) != 0) {
        fprintf(stderr, "Failed: %s\n", cmd);
        return -1;
    }
    return 0;
}

#endif 

#ifdef PLATFORM_WINDOWS

int tun_alloc(tomato_ctx_t *ctx)
{
    fprintf(stderr,
        "[tomato] Windows TUN: install WinTun and replace tun.c stubs.\n"
        "         See: https://www.wintun.net/\n");
    (void)ctx;
    return -1;
}

int tun_configure(tomato_ctx_t *ctx)
{
    (void)ctx;
    return -1;
}
#endif 
