/*
 * Copyright (C) 2013 Felix Fietkau <nbd@openwrt.org>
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

#include <sys/types.h>
#include <sys/stat.h>

#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <time.h>
#include <regex.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/socket.h>

#define SYSLOG_NAMES
#include <syslog.h>

#include <libubox/ustream.h>
#include <libubox/blobmsg_json.h>
#include <libubox/usock.h>
#include <libubox/uloop.h>
#include "libubus.h"
#include "syslog.h"

#define LOGD_CONNECT_RETRY	10

enum {
	LOG_STDOUT,
	LOG_FILE,
	LOG_NET,
};

enum {
	LOG_MSG,
	LOG_ID,
	LOG_PRIO,
	LOG_SOURCE,
	LOG_TIME,
	__LOG_MAX
};

static const struct blobmsg_policy log_policy[] = {
	[LOG_MSG] = { .name = "msg", .type = BLOBMSG_TYPE_STRING },
	[LOG_ID] = { .name = "id", .type = BLOBMSG_TYPE_INT32 },
	[LOG_PRIO] = { .name = "priority", .type = BLOBMSG_TYPE_INT32 },
	[LOG_SOURCE] = { .name = "source", .type = BLOBMSG_TYPE_INT32 },
	[LOG_TIME] = { .name = "time", .type = BLOBMSG_TYPE_INT64 },
};

/* how long logd gets to send the stream of a read request */
#define LOGD_REPLY_TIMEOUT	10000

static struct uloop_timeout reply_timeout;
static bool got_stream;
static int read_status;
static struct uloop_fd sender;
static struct ustream_fd log_stream;
static bool log_stream_open;
static regex_t regexp_preg;
static const char *log_file, *log_ip, *log_port, *log_prefix, *pid_file, *hostname, *regexp_pattern;
static int log_type = LOG_STDOUT;
static int log_size, log_udp, log_follow, log_trailer_null = 0;
static int log_timestamp;
static int logd_conn_tries = LOGD_CONNECT_RETRY;
static int facility_include;
static int facility_exclude;
static time_t log_since;
static uint32_t log_last_id;
static bool log_sent, log_resume, log_replay;
static uint32_t log_kept;
static char log_marker[PATH_MAX];

/* check for facility filter; return 0 if message shall be dropped */
static int check_facility_filter(int f)
{
	if (facility_include)
		return !!(facility_include & (1 << f));
	if (facility_exclude)
		return !(facility_exclude & (1 << f));
	return 1;
}

static const char* getcodetext(int value, CODE *codetable) {
	CODE *i;

	if (value >= 0)
		for (i = codetable; i->c_val != -1; i++)
			if (i->c_val == value)
				return (i->c_name);
	return "<unknown>";
};

static bool log_connect(void)
{
	sender.fd = usock((log_udp) ? (USOCK_UDP) : (USOCK_TCP), log_ip, log_port);
	if (sender.fd < 0)
		return false;

	uloop_fd_add(&sender, ULOOP_READ);

	if (log_udp < 2)
		syslog(LOG_INFO, "Logread connected to %s:%s via %s\n",
			log_ip, log_port, (log_udp) ? ("udp") : ("tcp"));

	if (log_udp == 1)
		++log_udp;

	return true;
}

/*
 * Stop reading the log while there is no connection. logd keeps the
 * messages, and the main loop asks for them again once it is back.
 */
static void log_disconnect(void)
{
	uloop_fd_delete(&sender);
	close(sender.fd);
	sender.fd = -1;
	log_resume = true;
	log_replay = true;
	uloop_end();
}

static void log_handle_fd(struct uloop_fd *u, unsigned int events)
{
	if (u->eof)
		log_disconnect();
}

/*
 * logd keeps what was logged since boot. The first instance after a boot
 * asks for all of it, a later one with the same pid file only for new ones.
 */
static void log_replay_once(void)
{
	if (!pid_file)
		return;

	snprintf(log_marker, sizeof(log_marker), "%s.replayed", pid_file);
	if (!access(log_marker, F_OK)) {
		log_since = time(NULL);
		log_marker[0] = '\0';
	} else {
		log_replay = true;
	}
}

/* leave the marker once all that logd had kept is through */
static void log_replay_done(void)
{
	int fd;

	if (!log_marker[0] || log_replay)
		return;

	fd = open(log_marker, O_CREAT | O_WRONLY, 0600);
	if (fd >= 0)
		close(fd);
	log_marker[0] = '\0';
}

static int log_notify(struct blob_attr *msg)
{
	struct blob_attr *tb[__LOG_MAX];
	struct stat s;
	char buf[LOG_LINE_SIZE + 128];
	char buf_ts[32];
	char buf_time[32];
	struct tm tm;
	uint32_t p;
	time_t t;
	uint32_t t_ms = 0;
	char *c, *m;
	int ret = 0;

	if (sender.fd < 0)
		return 0;

	blobmsg_parse(log_policy, ARRAY_SIZE(log_policy), tb, blob_data(msg), blob_len(msg));
	if (!tb[LOG_ID] || !tb[LOG_PRIO] || !tb[LOG_SOURCE] || !tb[LOG_TIME] || !tb[LOG_MSG])
		return 1;

	if ((log_type == LOG_FILE) && log_size && (!stat(log_file, &s)) && (s.st_size > log_size)) {
		char *old = malloc(strlen(log_file) + 5);

		close(sender.fd);
		if (old) {
			sprintf(old, "%s.old", log_file);
			rename(log_file, old);
			free(old);
		}
		sender.fd = open(log_file, O_CREAT | O_WRONLY | O_APPEND, 0600);
		if (sender.fd < 0) {
			fprintf(stderr, "failed to open %s: %m\n", log_file);
			exit(-1);
		}
	}
	p = blobmsg_get_u32(tb[LOG_PRIO]);

	if (!check_facility_filter(LOG_FAC(p)))
			return 0;

	m = blobmsg_get_string(tb[LOG_MSG]);
	if (regexp_pattern &&
	    regexec(&regexp_preg, m, 0, NULL, 0) == REG_NOMATCH)
		return 0;
	t = blobmsg_get_u64(tb[LOG_TIME]) / 1000;
	if (log_timestamp) {
		t_ms = blobmsg_get_u64(tb[LOG_TIME]) % 1000;
		snprintf(buf_ts, sizeof(buf_ts), "[%lu.%03u] ",
				(unsigned long)t, t_ms);
	}
	/* not ctime(): musl's aborts on a year with more than four digits */
	if (!localtime_r(&t, &tm) || tm.tm_year > 9999 - 1900 ||
	    !asctime_r(&tm, buf_time))
		return 1;
	c = buf_time;
	c[strlen(c) - 1] = '\0';

	if (log_type == LOG_NET) {
		uint32_t id = blobmsg_get_u32(tb[LOG_ID]);
		int err;

		/* sent by an earlier instance, or before the connection was lost */
		if (t < log_since || (log_sent && (int32_t)(id - log_last_id) <= 0))
			return 0;

		snprintf(buf, sizeof(buf), "<%u>", p);
		strncat(buf, c + 4, 16);
		if (log_timestamp) {
			strncat(buf, buf_ts, sizeof(buf) - strlen(buf) - 1);
		}
		if (hostname) {
			strncat(buf, hostname, sizeof(buf) - strlen(buf) - 1);
			strncat(buf, " ", sizeof(buf) - strlen(buf) - 1);
		}
		if (log_prefix) {
			strncat(buf, log_prefix, sizeof(buf) - strlen(buf) - 1);
			strncat(buf, ": ", sizeof(buf) - strlen(buf) - 1);
		}
		if (blobmsg_get_u32(tb[LOG_SOURCE]) == SOURCE_KLOG)
			strncat(buf, "kernel: ", sizeof(buf) - strlen(buf) - 1);
		strncat(buf, m, sizeof(buf) - strlen(buf) - 1);
		if (log_udp)
			err = write(sender.fd, buf, strlen(buf));
		else {
			size_t buflen = strlen(buf);
			if (!log_trailer_null)
				buf[buflen] = '\n';
			err = send(sender.fd, buf, buflen + 1, 0);
		}

		if (err < 0) {
			syslog(LOG_INFO, "Failed to send log data to %s:%s via %s\n",
				log_ip, log_port, (log_udp) ? ("udp") : ("tcp"));
			log_disconnect();
		} else {
			log_last_id = id;
			log_sent = true;
		}
	} else {
		snprintf(buf, sizeof(buf), "%s %s%s.%s%s %s\n",
			c, log_timestamp ? buf_ts : "",
			getcodetext(LOG_FAC(p) << 3, facilitynames),
			getcodetext(LOG_PRI(p), prioritynames),
			(blobmsg_get_u32(tb[LOG_SOURCE])) ? ("") : (" kernel:"), m);
		ret = write(sender.fd, buf, strlen(buf));
	}

	if (log_type == LOG_FILE)
		fsync(sender.fd);

	return ret;
}

static int usage(const char *prog)
{
	fprintf(stderr, "Usage: %s [options]\n"
		"Options:\n"
		"    -s <path>		Path to ubus socket\n"
		"    -l	<count>		Got only the last 'count' messages\n"
		"    -e	<pattern>	Filter messages with a regexp\n"
		"    -r	<server> <port>	Stream message to a server\n"
		"    -F	<file>		Log file\n"
		"    -S	<bytes>		Log size\n"
		"    -p	<file>		PID file\n"
		"    -h	<hostname>	Add hostname to the message\n"
		"    -P	<prefix>	Prefix custom text to streamed messages\n"
		"    -z	<facility>	handle only messages with given facility (0-23), repeatable\n"
		"    -Z	<facility>	ignore messages with given facility (0-23), repeatable\n"
		"    -f			Follow log messages\n"
		"    -u			Use UDP as the protocol\n"
		"    -t			Add an extra timestamp\n"
		"    -0			Use \\0 instead of \\n as trailer when using TCP\n"
		"\n", prog);
	return 1;
}

static void logread_fd_data_cb(struct ustream *s, int bytes)
{
	while (true) {
		struct blob_attr *a;
		int len, cur_len;

		a = (void*) ustream_get_read_buf(s, &len);
		if (len < sizeof(*a))
			break;

		cur_len = blob_len(a) + sizeof(*a);
		if (len < cur_len)
			break;

		log_notify(a);
		ustream_consume(s, cur_len);
		if (log_kept && !--log_kept)
			log_replay_done();
	}
}

static void logread_fd_state_cb(struct ustream *s)
{
	if (log_follow)
		logd_conn_tries = LOGD_CONNECT_RETRY;
	uloop_end();
}

/* comes before the stream: how many messages from logd's buffer it starts with */
static void logread_data_cb(struct ubus_request *req, int type, struct blob_attr *msg)
{
	static const struct blobmsg_policy policy = {
		.name = "lines", .type = BLOBMSG_TYPE_INT32
	};
	struct blob_attr *tb;

	if (!msg)
		return;

	blobmsg_parse(&policy, 1, &tb, blob_data(msg), blob_len(msg));
	if (tb)
		log_kept = blobmsg_get_u32(tb);
}

static void logread_fd_cb(struct ubus_request *req, int fd)
{
	memset(&log_stream, 0, sizeof(log_stream));

	got_stream = true;
	uloop_timeout_cancel(&reply_timeout);
	log_stream.stream.notify_read = logread_fd_data_cb;
	log_stream.stream.notify_state = logread_fd_state_cb;
	ustream_fd_init(&log_stream, fd);
	log_stream_open = true;
	/* only now, as a failed request has to ask again */
	log_replay = false;
	if (!log_kept)
		log_replay_done();
}

static void logread_fd_close(void)
{
	if (!log_stream_open)
		return;

	ustream_free(&log_stream.stream);
	close(log_stream.fd.fd);
	log_stream_open = false;
}

/* logd hung, or went away before it answered */
static void logread_reply_timeout(struct uloop_timeout *t)
{
	fprintf(stderr, "logd did not answer within %d s\n", LOGD_REPLY_TIMEOUT / 1000);
	read_status = UBUS_STATUS_TIMEOUT;
	uloop_end();
}

/* the request is over; if no stream came with it, none will */
static void logread_complete_cb(struct ubus_request *req, int ret)
{
	if (got_stream)
		return;

	uloop_timeout_cancel(&reply_timeout);
	fprintf(stderr, "logd sent no log: %s\n", ubus_strerror(ret));
	read_status = ret ? ret : UBUS_STATUS_NO_DATA;
	uloop_end();
}

/*
 * SIGINT or SIGTERM. uloop's own handlers for them only set a flag, and
 * uloop_run() clears it when it starts, so it loses a signal that comes
 * between two uloop_run() calls. logread -f makes such a call for every
 * read request. A signal watcher wakes the loop instead.
 */
static void logread_signal_cb(struct uloop_signal *s)
{
	uloop_end();
}

static struct uloop_signal sigint = { .cb = logread_signal_cb, .signo = SIGINT };
static struct uloop_signal sigterm = { .cb = logread_signal_cb, .signo = SIGTERM };

/* like uloop_init(), leave a signal alone that the caller ignores */
static void logread_signal_add(struct uloop_signal *s)
{
	struct sigaction sa;

	if (sigaction(s->signo, NULL, &sa) || sa.sa_handler == SIG_IGN)
		return;

	uloop_signal_add(s);
}

static bool wait_done;

static void logread_wait_cb(struct uloop_timeout *t)
{
	wait_done = true;
	uloop_end();
}

/*
 * Wait in the event loop, where a signal ends the wait as it ends the
 * program. Return false when one did.
 */
static bool logread_wait(int msecs)
{
	struct uloop_timeout t = { .cb = logread_wait_cb };

	wait_done = false;
	uloop_timeout_set(&t, msecs);
	uloop_run();
	uloop_timeout_cancel(&t);

	return wait_done;
}

static void logread_setup_output(int lines)
{
	if (sender.fd || sender.cb)
		return;

	if (log_ip && log_port) {
		openlog("logread", LOG_PID, LOG_DAEMON);
		log_type = LOG_NET;
		sender.cb = log_handle_fd;
		sender.fd = -1;
		log_replay_once();
	} else if (log_file) {
		log_type = LOG_FILE;
		sender.fd = open(log_file, O_CREAT | O_WRONLY| O_APPEND, 0600);
		if (sender.fd < 0) {
			fprintf(stderr, "failed to open %s: %m\n", log_file);
			exit(-1);
		}
		if (log_follow && !lines)
			log_replay_once();
	} else {
		sender.fd = STDOUT_FILENO;
	}
}

int main(int argc, char **argv)
{
	struct ubus_context *ctx;
	uint32_t id, logd_id = 0;
	const char *ubus_socket = NULL;
	int ch, ret, lines = 0;
	static struct blob_buf b;

	signal(SIGPIPE, SIG_IGN);

	while ((ch = getopt(argc, argv, "u0fcs:l:z:Z:r:F:p:S:P:h:e:t")) != -1) {
		switch (ch) {
		case 'u':
			log_udp = 1;
			break;
		case '0':
			log_trailer_null = 1;
			break;
		case 's':
			ubus_socket = optarg;
			break;
		case 'r':
			log_ip = optarg++;
			log_port = argv[optind++];
			break;
		case 'F':
			log_file = optarg;
			break;
		case 'p':
			pid_file = optarg;
			break;
		case 'P':
			log_prefix = optarg;
			break;
		case 'f':
			log_follow = 1;
			break;
		case 'l':
			lines = atoi(optarg);
			break;
		case 'z':
			id = strtoul(optarg, NULL, 0) & 0x1f;
			facility_include |= (1 << id);
			break;
		case 'Z':
			id = strtoul(optarg, NULL, 0) & 0x1f;
			facility_exclude |= (1 << id);
			break;
		case 'S':
			log_size = atoi(optarg);
			if (log_size < 1)
				log_size = 1;
			log_size *= 1024;
			break;
		case 'h':
			hostname = optarg;
			break;
		case 'e':
			if (!regcomp(&regexp_preg, optarg, REG_NOSUB)) {
				regexp_pattern = optarg;
			}
			break;
		case 't':
			log_timestamp = 1;
			break;
		default:
			return usage(*argv);
		}
	}
	uloop_init();
	logread_signal_add(&sigint);
	logread_signal_add(&sigterm);

	ctx = ubus_connect(ubus_socket);
	if (!ctx) {
		fprintf(stderr, "Failed to connect to ubus\n");
		return -1;
	}
	ubus_add_uloop(ctx);

	if (log_follow && pid_file) {
		FILE *fp = fopen(pid_file, "w+");
		if (fp) {
			fprintf(fp, "%d", getpid());
			fclose(fp);
		}
	}

	/* ugly ugly ugly ... we need a real reconnect logic */
	do {
		struct ubus_request req = { 0 };

		ret = ubus_lookup_id(ctx, "log", &id);
		if (ret) {
			fprintf(stderr, "Failed to find log object: %s\n", ubus_strerror(ret));
			sleep(1);
			continue;
		}
		logd_conn_tries = 0;

		/* a new logd counts from the start and has only new messages */
		if (logd_id && id != logd_id) {
			log_sent = false;
			log_replay = true;
		}
		logd_id = id;

		logread_setup_output(lines);

		/*
		 * Connect before asking logd for the log. log_notify() cannot
		 * keep what arrives while there is no connection, and at boot
		 * that was everything up to when the network came up.
		 */
		if (log_type == LOG_NET && sender.fd < 0) {
			if (log_resume && !logread_wait(1000))
				break;
			while (!log_connect()) {
				if (!logread_wait(1000))
					goto out;
			}
		}

		/* Without a number of lines, logd sends all that it has kept. */
		blob_buf_init(&b, 0);
		blobmsg_add_u8(&b, "stream", 1);
		blobmsg_add_u8(&b, "oneshot", !log_follow);
		if (lines)
			blobmsg_add_u32(&b, "lines", lines);
		else if (log_follow && !log_replay)
			blobmsg_add_u32(&b, "lines", 0);
		log_resume = false;

		got_stream = false;
		log_kept = 0;
		read_status = 0;
		reply_timeout.cb = logread_reply_timeout;
		ubus_invoke_async(ctx, id, "read", b.head, &req);
		req.data_cb = logread_data_cb;
		req.fd_cb = logread_fd_cb;
		req.complete_cb = logread_complete_cb;
		ubus_complete_request_async(ctx, &req);
		uloop_timeout_set(&reply_timeout, LOGD_REPLY_TIMEOUT);

		uloop_run();
		uloop_timeout_cancel(&reply_timeout);
		ubus_abort_request(ctx, &req);
		logread_fd_close();

		if (read_status) {
			ret = read_status;
			/*
			 * follow: ask again, as after a lost stream, but not
			 * at once, or logread spins when logd fails every
			 * request as soon as it gets it
			 */
			if (log_follow) {
				if (!logread_wait(1000))
					break;
				logd_conn_tries = LOGD_CONNECT_RETRY;
			}
		}

	} while (log_resume || logd_conn_tries--);

out:
	ubus_free(ctx);
	uloop_done();

	if (log_follow && pid_file)
		unlink(pid_file);

	return ret;
}
