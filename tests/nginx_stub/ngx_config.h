/* nginx 最小 stub：ngx_config.h。
 * 仅覆盖 ngx_stream_mieru_module 胶水层用到的特性宏；语义与真实头一致，
 * 类型/常量值照抄 nginx 1.28.0 源码。真实构建（make module）不经过本目录。 */
#ifndef NGX_STUB_CONFIG_H
#define NGX_STUB_CONFIG_H

/* 与 nginx 自身平台头一致：放开 POSIX/GNU 特性（clock_gettime、
 * getsockopt 等）。 */
#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>
#include <errno.h>
#include <time.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

/* nginx 平台头在 ngx_config.h 定义定长/不定长整型别名；照搬
 * ngx_linux_config.h 的 u_short。 */
typedef unsigned short u_short;

#define NGX_HAVE_INET6      1
#define NGX_HAVE_KQUEUE     0
#define NGX_HAVE_EPOLLRDHUP 0
#define NGX_STREAM_SSL      0

#endif /* NGX_STUB_CONFIG_H */
