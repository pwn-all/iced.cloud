/*
 * LD_PRELOAD shim for coturn: keep the kernel's socket buffer sizes.
 *
 * coturn sets SO_SNDBUF and SO_RCVBUF to 64 KiB on its sockets (ss shows
 * tb131072). A fixed size turns off Linux TCP buffer autotuning, so a
 * client 300 ms away receives at most about 80 KB per round trip on each
 * TCP/TLS connection, however fast the path is. On a roaming phone behind
 * TURN TCP that capped six bulk lanes at about 1 MiB/s with no packet loss;
 * without the cap the same phone reached 2.8 MiB/s.
 *
 * With this shim the sysctls in 99-iced-turn.conf decide: tcp_rmem/tcp_wmem
 * autotune TCP up to 16 MiB, and UDP sockets use rmem/wmem_default.
 *
 * Build: cc -O2 -Wall -shared -fPIC -o libcoturn_keep_kernel_bufs.so coturn_keep_kernel_bufs.c -ldl
 * Install: /usr/local/lib/libcoturn_keep_kernel_bufs.so and coturn-kernel-buffers.conf
 * Check: ss -tm '( sport = :3478 )' shows tb and rb above 131072 once data flows.
 */
#define _GNU_SOURCE
#include <stddef.h>
#include <dlfcn.h>
#include <sys/socket.h>
#include <sys/types.h>

typedef int (*setsockopt_fn)(int, int, int, const void *, socklen_t);
static setsockopt_fn real_setsockopt = NULL;

__attribute__((constructor))
static void init_real_setsockopt(void)
{
	real_setsockopt = (setsockopt_fn)dlsym(RTLD_NEXT, "setsockopt");
}

int setsockopt(int sockfd, int level, int optname, const void *optval, socklen_t optlen)
{
	if (!real_setsockopt) real_setsockopt = (setsockopt_fn)dlsym(RTLD_NEXT, "setsockopt");
	if (level == SOL_SOCKET && (optname == SO_RCVBUF || optname == SO_SNDBUF)) return 0;
	return real_setsockopt(sockfd, level, optname, optval, optlen);
}
