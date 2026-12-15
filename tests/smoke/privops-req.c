/*
 * Copyright (C) 2026 by Vladyslav V. Prodan <github.com/click0>. All rights reserved.
 *
 * tests/smoke/privops-req.c — 1.1.133: one request on crated's privops
 * socket, as crate(1) sends it (an nvlist of strings), for the smoke
 * checks of requests crate(1) itself would not make. FreeBSD only:
 *
 *   cc -o privops-req tests/smoke/privops-req.c -lnv
 *   privops-req <socket> verb=<verb> [key=value ...]
 *
 * prints "<status> <body>" (status -1 when the reply has none) and exits
 * 0 once a reply came; 1 on a transport error, 2 on a usage error.
 */

#include <sys/types.h>
#include <sys/nv.h>
#include <sys/socket.h>
#include <sys/un.h>

#include <err.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int
main(int argc, char **argv)
{
	struct sockaddr_un sun;
	nvlist_t *req, *resp;
	intmax_t status;
	char *eq;
	int fd, i;

	if (argc < 3) {
		fprintf(stderr, "usage: privops-req socket key=value ...\n");
		return (2);
	}
	memset(&sun, 0, sizeof(sun));
	sun.sun_family = AF_UNIX;
	if (strlcpy(sun.sun_path, argv[1], sizeof(sun.sun_path)) >= sizeof(sun.sun_path))
		errx(2, "%s: socket path too long", argv[1]);

	req = nvlist_create(0);
	for (i = 2; i < argc; i++) {
		if ((eq = strchr(argv[i], '=')) == NULL)
			errx(2, "%s: not key=value", argv[i]);
		*eq = '\0';
		nvlist_add_string(req, argv[i], eq + 1);
	}
	if (nvlist_error(req) != 0)
		errc(1, nvlist_error(req), "nvlist");

	if ((fd = socket(AF_UNIX, SOCK_STREAM, 0)) == -1)
		err(1, "socket");
	if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == -1)
		err(1, "connect %s", argv[1]);
	if (nvlist_send(fd, req) != 0)
		err(1, "nvlist_send");
	nvlist_destroy(req);
	if ((resp = nvlist_recv(fd, 0)) == NULL)
		err(1, "nvlist_recv");
	close(fd);

	status = nvlist_exists_number(resp, "status") ?
	    (intmax_t)nvlist_get_number(resp, "status") : -1;
	printf("%jd %s\n", status,
	    nvlist_exists_string(resp, "body") ? nvlist_get_string(resp, "body") : "");
	nvlist_destroy(resp);
	return (0);
}
