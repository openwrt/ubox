/*
 * Copyright (C) 2013 John Crispin <blogic@openwrt.org>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License version 2.1
 * as published by the Free Software Foundation
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 */

#include <linux/un.h>

#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>

#include <fcntl.h>
#include <regex.h>
#include <time.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <syslog.h>
#include <errno.h>
#include <ctype.h>
#include <limits.h>

#include <libubox/uloop.h>
#include <libubox/usock.h>
#include <libubox/ustream.h>
#include <libubox/utils.h>

#include "syslog.h"

#define LOG_DEFAULT_SIZE	(16 * 1024)
#define LOG_DEFAULT_SOCKET	"/dev/log"
#define SYSLOG_PADDING		16

#define KLOG_DEFAULT_DEV	"/dev/kmsg"
#define KLOG_DEFAULT_PROC	"/proc/kmsg"

/* the longest record of /dev/kmsg, CONSOLE_EXT_LOG_MAX in older kernels */
#define KLOG_RECORD_SIZE	8192

/* go back to the main loop after this many records, for the other sources */
#define KLOG_RECORDS_MAX	64

/* pad the text of an entry so that the next header is aligned */
#define LOG_ALIGN	__alignof__(struct log_head)
#define PAD(x)		(((x) + LOG_ALIGN - 1) & ~(LOG_ALIGN - 1))

/*
 * The smallest buffer: an entry with the longest message, LOG_LINE_SIZE
 * bytes with the NUL, and the header of the entry or end marker after it.
 */
#define LOG_MIN_SIZE	(LOG_LINE_SIZE + 2 * sizeof(struct log_head))

static char *log_dev = LOG_DEFAULT_SOCKET;
static int log_size = LOG_DEFAULT_SIZE;
static struct log_head *log, *log_end, *oldest, *newest;
static unsigned int current_id = 0;
static bool klog_backlog;
static regex_t pat_prio;
static regex_t pat_tstamp;
static struct udebug ud;
static struct udebug_buf udb_kernel, udb_user, udb_debug;
static const struct udebug_buf_meta meta_kernel = {
	.name = "kernel",
	.format = UDEBUG_FORMAT_STRING,
};
static const struct udebug_buf_meta meta_user = {
	.name = "syslog",
	.format = UDEBUG_FORMAT_STRING,
};
static const struct udebug_buf_meta meta_debug = {
	.name = "debug",
	.format = UDEBUG_FORMAT_STRING,
};
static struct udebug_ubus_ring rings[] = {
	{
		.buf = &udb_kernel,
		.meta = &meta_kernel,
		.default_entries = 1024,
		.default_size = 65536,
	},
	{
		.buf = &udb_user,
		.meta = &meta_user,
		.default_entries = 1024,
		.default_size = 65536,
	},
	{
		.buf = &udb_debug,
		.meta = &meta_debug,
		.default_entries = 1024,
		.default_size = 65536,
	},
};

static struct log_head*
log_next(struct log_head *h, int size)
{
	struct log_head *n = (struct log_head *) &h->data[PAD(size)];

	/* an entry starts at log when its header doesn't fit before log_end */
	return (n + 1 > log_end) ? (log) : (n);
}

static uint64_t
get_kernel_ts(const char *ts_sec, const char *ts_usec)
{
	uint64_t ts = strtoull(ts_sec, NULL, 10) * UDEBUG_TS_SEC +
		      strtoull(ts_usec, NULL, 10);
	struct timespec wall, mono;

	if (clock_gettime(CLOCK_REALTIME, &wall) ||
	    clock_gettime(CLOCK_MONOTONIC, &mono))
		return 0;

	ts += (wall.tv_sec - mono.tv_sec) * UDEBUG_TS_SEC;
	ts += (wall.tv_nsec - mono.tv_nsec) / 1000;

	return ts;
}

static void
log_add_udebug(int priority, char *buf, int size, int source)
{
	regmatch_t matches[4];
	struct udebug_buf *udb;
	uint64_t ts = 0;

	if (source == SOURCE_KLOG)
		udb = &udb_kernel;
	else if ((priority & LOG_FACMASK) == LOG_LOCAL7)
		udb = &udb_debug;
	else
		udb = &udb_user;

	if (!udebug_buf_valid(udb))
		return;

	if (source == SOURCE_KLOG &&
	    !regexec(&pat_tstamp, buf, 4, matches, 0)) {
		ts = get_kernel_ts(&buf[matches[1].rm_so], &buf[matches[2].rm_so]);
		buf += matches[3].rm_so;
		size -= matches[3].rm_so;
	}

	if (!ts)
		ts = udebug_timestamp();

	udebug_entry_init_ts(udb, ts);
	udebug_entry_printf(udb, "<%d>", priority);
	udebug_entry_append(udb, buf, size - 1);
	udebug_entry_add(udb);
}

static void
log_get_time(struct timespec *ts, const char *buf, int source)
{
	regmatch_t matches[4];
	uint64_t usec;

	clock_gettime(CLOCK_REALTIME, ts);

	/*
	 * Kernel messages from before the start of logd have the time in the
	 * text only. Do not use it for new ones: the kernel clock is not
	 * adjusted by NTP and drifts away with the uptime.
	 */
	if (source != SOURCE_KLOG || !klog_backlog ||
	    regexec(&pat_tstamp, buf, 4, matches, 0))
		return;

	usec = get_kernel_ts(&buf[matches[1].rm_so], &buf[matches[2].rm_so]);
	if (!usec)
		return;

	ts->tv_sec = usec / UDEBUG_TS_SEC;
	ts->tv_nsec = usec % UDEBUG_TS_SEC * 1000;
}

void
log_add(char *buf, int size, int source)
{
	regmatch_t matches[3];
	struct log_head *next;
	int priority = 0;
	int ret;
	char *c;

	/* bounce out if we don't have init'ed yet (regmatch etc will blow) */
	if (!log) {
		fprintf(stderr, "%s", buf);
		return;
	}

	for (c = buf; *c; c++) {
		if (*c == '\n')
		*c = ' ';
	}

	while (size > 1 && isspace(buf[size - 2]))
		size--;

	buf[size - 1] = 0;

	/* strip the priority */
	ret = regexec(&pat_prio, buf, 3, matches, 0);
	if (!ret) {
		priority = atoi(&buf[matches[1].rm_so]);
		size -= matches[2].rm_so;
		buf += matches[2].rm_so;
	}

	/* strip syslog timestamp */
	if ((source == SOURCE_SYSLOG) && (size > SYSLOG_PADDING) && (buf[SYSLOG_PADDING - 1] == ' ')) {
		size -= SYSLOG_PADDING;
		buf += SYSLOG_PADDING;
	}

	log_add_udebug(priority, buf, size, source);

	/* debug message */
	if ((priority & LOG_FACMASK) == LOG_LOCAL7)
		return;

	/* cut kernel lines to LOG_LINE_SIZE like the others, see LOG_MIN_SIZE */
	if (size > LOG_LINE_SIZE) {
		size = LOG_LINE_SIZE;
		buf[size - 1] = 0;
	}

	/* find new oldest entry */
	next = log_next(newest, size);
	if (next > newest) {
		while ((oldest > newest) && (oldest <= next) && (oldest != log)) {
			oldest = log_next(oldest, oldest->size);

			/*
			 * past the last entry of the previous round, what is left
			 * is stale data: the oldest entry is at the start
			 */
			if ((oldest > newest) && !oldest->size)
				oldest = log;
		}
	} else {
		//fprintf(stderr, "Log wrap\n");
		newest->size = 0;
		next = log_next(log, size);
		for (oldest = log; oldest <= next && oldest->size; oldest = log_next(oldest, oldest->size))
			;
		/* nothing is left of the previous round: the new entry is the oldest */
		if (!oldest->size)
			oldest = log;
		newest = log;
	}

	/* add the log message */
	newest->size = size;
	newest->id = current_id++;
	newest->priority = priority;
	newest->source = source;
	log_get_time(&newest->ts, buf, source);
	strcpy(newest->data, buf);

	ubus_notify_log(newest);

	newest = next;
}

static void
syslog_handle_fd(struct uloop_fd *fd, unsigned int events)
{
	static char buf[LOG_LINE_SIZE];
	int len;

	while (1) {
		len = recv(fd->fd, buf, LOG_LINE_SIZE - 1, 0);
		if (len < 0) {
			if (errno == EINTR)
				continue;

			break;
		}
		if (!len)
			break;

		buf[len] = 0;

		log_add(buf, strlen(buf) + 1, SOURCE_SYSLOG);
	}
}

static void
klog_cb(struct ustream *s, int bytes)
{
	struct ustream_buf *buf = s->r.head;
	char *newline, *str;
	int len;

	do {
		str = ustream_get_read_buf(s, NULL);
		if (!str)
			break;
		newline = strchr(buf->data, '\n');
		if (!newline)
			break;
		*newline = 0;
		len = newline + 1 - str;
		log_add(buf->data, len, SOURCE_KLOG);
		ustream_consume(s, len);
	} while (1);
}

/* undo the \xNN escapes of /dev/kmsg in place */
static void
klog_unescape(char *str)
{
	unsigned int c;
	char *out;

	for (out = str; *str; out++) {
		if (str[0] == '\\' && str[1] == 'x' &&
		    isxdigit(str[2]) && isxdigit(str[3])) {
			sscanf(str + 2, "%2x", &c);
			*out = c;
			str += 4;
		} else {
			*out = *str++;
		}
	}
	*out = 0;
}

/*
 * A record is "<priority>,<sequence>,<usec>,<flags>[,...];<text>\n", followed
 * by lines with the device it belongs to. Add each line of the text in the
 * format of /proc/kmsg.
 */
static void
klog_add_record(char *rec)
{
	static char line[KLOG_RECORD_SIZE + 64];
	unsigned long long usec;
	unsigned int prio;
	char *text, *next;
	int len;

	text = strchr(rec, ';');
	if (!text || sscanf(rec, "%u,%*u,%llu,", &prio, &usec) != 2)
		return;

	text++;
	text[strcspn(text, "\n")] = 0;
	klog_unescape(text);

	while ((next = strsep(&text, "\n"))) {
		len = snprintf(line, sizeof(line), "<%u>[%5llu.%06llu] %s", prio,
			       usec / 1000000, usec % 1000000, next);
		log_add(line, len + 1, SOURCE_KLOG);
	}
}

static void
klog_handle_fd(struct uloop_fd *fd, unsigned int events)
{
	static char buf[KLOG_RECORD_SIZE + 1];
	int i, len;

	for (i = 0; i < KLOG_RECORDS_MAX; i++) {
		len = read(fd->fd, buf, sizeof(buf) - 1);
		if (len < 0) {
			/* EPIPE: records were overwritten, continue after them */
			if (errno == EINTR || errno == EPIPE)
				continue;

			klog_backlog = false;
			break;
		}
		if (!len)
			break;

		buf[len] = 0;
		klog_add_record(buf);
	}
}

static struct uloop_fd syslog_fd = {
	.cb = syslog_handle_fd
};

static struct uloop_fd klog_fd = {
	.cb = klog_handle_fd
};

static struct ustream_fd klog = {
	.stream.string_data = true,
	.stream.notify_read = klog_cb,
};

static int
klog_open(void)
{
	struct stat st;
	int fd;

	/*
	 * A read of /proc/kmsg blocks in spite of O_NONBLOCK when another
	 * reader takes the message first, and all users of syslog() with it.
	 * Only use it when /dev/kmsg is missing or disabled.
	 */
	fd = open(KLOG_DEFAULT_DEV, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
	if (fd >= 0) {
		klog_fd.fd = fd;
		/* poll reports overwritten records as an error, keep the fd */
		if (!fstat(fd, &st) && S_ISCHR(st.st_mode) &&
		    !uloop_fd_add(&klog_fd, ULOOP_READ | ULOOP_ERROR_CB)) {
			klog_backlog = true;
			return 0;
		}
		close(fd);
	}

	fd = open(KLOG_DEFAULT_PROC, O_RDONLY | O_NONBLOCK);
	if (fd < 0) {
		fprintf(stderr, "Failed to open %s\n", KLOG_DEFAULT_PROC);
		return -1;
	}
	fcntl(fd, F_SETFD, fcntl(fd, F_GETFD) | FD_CLOEXEC);
	ustream_fd_init(&klog, fd);
	return 0;
}

static int
syslog_open(void)
{
	unlink(log_dev);
	syslog_fd.fd = usock(USOCK_UNIX | USOCK_UDP | USOCK_SERVER | USOCK_NONBLOCK, log_dev, NULL);
	if (syslog_fd.fd < 0) {
		fprintf(stderr,"Failed to open %s\n", log_dev);
		return -1;
	}
	chmod(log_dev, 0666);
	uloop_fd_add(&syslog_fd, ULOOP_READ | ULOOP_EDGE_TRIGGER);

	return 0;
}

struct log_head*
log_list(unsigned int count, struct log_head *h)
{
	/*
	 * Entries up to "back" behind current_id: the last count ones, all of
	 * them for 0. Unlike comparing ids, this still works once they wrap
	 * around.
	 */
	unsigned int back = count ? count : UINT_MAX;

	/* oldest and newest only meet while the buffer is empty */
	if (oldest == newest)
		return NULL;

	if (!h && current_id - oldest->id <= back)
		return oldest;
	if (!h)
		h = oldest;

	while (h != newest) {
		h = log_next(h, h->size);
		if (!h->size && (h > newest))
			h = log;
		if (current_id - h->id <= back && (h != newest))
			return h;
	}

	return NULL;
}

int
log_buffer_init(int size)
{
	struct log_head *_log;

	if (size < (int) LOG_MIN_SIZE)
		size = LOG_MIN_SIZE;

	_log = calloc(1, size);
	if (!_log) {
		fprintf(stderr, "Failed to initialize log buffer with size %d\n", log_size);
		return -1;
	}

	if (log && ((log_size + sizeof(struct log_head)) < size)) {
		struct log_head *start = _log;
		struct log_head *end = ((void*) _log) + size;
		struct log_head *l;

		l = log_list(0, NULL);
		while ((start < end) && l && l->size) {
			memcpy(start, l, PAD(sizeof(struct log_head) + l->size));
			start = (struct log_head *) &l->data[PAD(l->size)];
			l = log_list(0, l);
		}
		free(log);
		newest = start;
		newest->size = 0;
		oldest = log = _log;
		log_end = ((void*) log) + size;
	} else {
		oldest = newest = log = _log;
		log_end = ((void*) log) + size;
	}
	log_size = size;

	return 0;
}

void log_udebug_config(struct udebug_ubus *ctx, struct blob_attr *data,
		       bool enabled)
{
	udebug_ubus_apply_config(&ud, rings, ARRAY_SIZE(rings), data, enabled);
}

void
log_init(int _log_size)
{
	if (_log_size > 0)
		log_size = _log_size;

	regcomp(&pat_prio, "^<([0-9]*)>(.*)", REG_EXTENDED);
	regcomp(&pat_tstamp, "^\\[[ 0]*([0-9]*).([0-9]*)\\] ?(.*)", REG_EXTENDED);

	if (log_buffer_init(log_size)) {
		fprintf(stderr, "Failed to allocate log memory\n");
		exit(-1);
	}

	udebug_init(&ud);
	udebug_auto_connect(&ud, NULL);
	for (size_t i = 0; i < ARRAY_SIZE(rings); i++)
		udebug_ubus_ring_init(&ud, &rings[i]);

	syslog_open();
	klog_open();
	openlog("sysinit", LOG_CONS, LOG_DAEMON);
}

void
log_shutdown(void)
{
	if (syslog_fd.registered) {
		uloop_fd_delete(&syslog_fd);
		close(syslog_fd.fd);
	}

	if (klog_fd.registered) {
		uloop_fd_delete(&klog_fd);
		close(klog_fd.fd);
	} else {
		ustream_free(&klog.stream);
		close(klog.fd.fd);
	}
	free(log);
	regfree(&pat_prio);
	regfree(&pat_tstamp);
}
