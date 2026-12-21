/*
 * Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
 *
 * tests/smoke/privops-raw.c — 1.1.145: requests on crated's privops
 * socket that libnv's nvlist_send() does not make, written byte by byte
 * (sys/contrib/libnv: nvlist.c, bsd_nvpair.c). No libnv:
 *
 *   cc -o privops-raw tests/smoke/privops-raw.c
 *   privops-raw <socket> nest <levels>   an nvlist in an nvlist, <levels> deep
 *   privops-raw <socket> fds             three descriptors no field refers to
 *
 * prints the status of the reply, or "none" when the connection ended
 * without one, and exits 0; 1 on a local error, 2 on a usage error.
 */

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <err.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define	HDR		19	/* struct nvlist_header, struct nvpair_header */
#define	LEVEL		(HDR + 1 + HDR)	/* a pair named "" and its nvlist's header */
#define	T_NVLIST	5	/* NV_TYPE_NVLIST */

static unsigned char *
le(unsigned char *p, uint64_t v, int n)
{

	for (; n > 0; n--, v >>= 8)
		*p++ = v & 0xff;
	return (p);
}

/* magic, version, flags, descriptors, size of what follows */
static unsigned char *
nvlist_header(unsigned char *p, uint64_t fds, uint64_t size)
{

	*p++ = 0x6c;
	*p++ = 0;
	*p++ = 0;
	return (le(le(p, fds, 8), size, 8));
}

/* 0 when all was written; -1 when the peer went first */
static int
put(int fd, const unsigned char *p, size_t n)
{
	ssize_t w;

	while (n > 0) {
		if ((w = write(fd, p, n)) <= 0)
			return (-1);
		p += w;
		n -= w;
	}
	return (0);
}

static int
put_fds(int fd)
{
	union {
		struct cmsghdr hdr;
		char buf[CMSG_SPACE(3 * sizeof(int))];
	} c;
	int fds[3] = { 0, 0, 0 };
	struct cmsghdr *cm;
	struct msghdr m;
	struct iovec io;
	char dummy = 0;

	memset(&m, 0, sizeof(m));
	memset(&c, 0, sizeof(c));
	io.iov_base = &dummy;
	io.iov_len = 1;
	m.msg_iov = &io;
	m.msg_iovlen = 1;
	m.msg_control = c.buf;
	m.msg_controllen = sizeof(c.buf);
	cm = CMSG_FIRSTHDR(&m);
	cm->cmsg_level = SOL_SOCKET;
	cm->cmsg_type = SCM_RIGHTS;
	cm->cmsg_len = CMSG_LEN(sizeof(fds));
	memcpy(CMSG_DATA(cm), fds, sizeof(fds));
	return (sendmsg(fd, &m, 0) == 1 ? 0 : -1);
}

/* crated's reply is {"status": <number>, "body": <string>} */
static void
reply(int fd)
{
	unsigned char b[HDR + HDR + 7 + 8];
	uint64_t v = 0;
	size_t got = 0;
	ssize_t r;
	int i;

	while (got < sizeof(b) && (r = read(fd, b + got, sizeof(b) - got)) > 0)
		got += r;
	if (got < sizeof(b) || memcmp(b + 2 * HDR, "status", 7) != 0) {
		printf("none\n");
		return;
	}
	for (i = 7; i >= 0; i--)
		v = v << 8 | b[2 * HDR + 7 + i];
	printf("%ju\n", (uintmax_t)v);
}

int
main(int argc, char **argv)
{
	struct sockaddr_un sun;
	unsigned char *buf, *p;
	size_t levels = 0, size, left;
	int fd, sndbuf;

	if (argc == 4 && strcmp(argv[2], "nest") == 0)
		levels = strtoul(argv[3], NULL, 10);
	else if (argc != 3 || strcmp(argv[2], "fds") != 0) {
		fprintf(stderr, "usage: privops-raw socket nest levels | fds\n");
		return (2);
	}
	signal(SIGPIPE, SIG_IGN);
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	if (strlen(argv[1]) >= sizeof(sun.sun_path))
		errx(2, "%s: socket path too long", argv[1]);
	strcpy(sun.sun_path, argv[1]);

	left = levels * LEVEL;
	size = HDR + left;
	if ((p = buf = malloc(size)) == NULL)
		err(1, "malloc");
	p = nvlist_header(p, levels > 0 ? 0 : 3, left);
	while (left > 0) {
		left -= LEVEL;
		*p++ = T_NVLIST;
		p = le(p, 1, 2);		/* the name's size: "" */
		p = le(p, HDR + left, 8);	/* the data's */
		p = le(p, 0, 8);		/* items */
		*p++ = '\0';
		p = nvlist_header(p, 0, left);
	}

	if ((fd = socket(AF_UNIX, SOCK_STREAM, 0)) == -1)
		err(1, "socket");
	/* the sender's buffer is what bounds the bytes queued at crated */
	sndbuf = size + 65536;
	if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)) == -1)
		err(1, "SO_SNDBUF %d", sndbuf);
	if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == -1)
		err(1, "connect %s", argv[1]);
	if (put(fd, buf, size) == 0 && levels == 0)
		(void)put_fds(fd);
	reply(fd);
	return (0);
}
