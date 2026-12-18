/*
 * Copyright (c) 2022 Yunshan Networks
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <stdlib.h>
#include <string.h>
#include <netinet/in.h>
#include <getopt.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <dirent.h>
#include <limits.h>
#include <time.h>
#include "tracer.h"
#include "socket.h"
#include "proc.h"
#include "../memleak.h"

#define DF_BPF_NAME           "deepflow-ebpfctl"
#define DF_BPF_VERSION        "v1.0.0"
#define LINUX_VER_LEN         128
#define CMD_BUF_SZ	      256
#define TIMEOUT_DEF	      60
#define PROC_CACHE_RECLAIM_OLDER_THAN_DEF 60
#define OPT_OLDER_THAN	      1000
#define OPT_TOP               1001

static char *match_str_def = ".*";
static char *comm_str_def = "";

typedef enum df_bpf_cmd_e {
	DF_BPF_CMD_ADD,
	DF_BPF_CMD_DEL,
	DF_BPF_CMD_SET,
	DF_BPF_CMD_ON,
	DF_BPF_CMD_OFF,
	DF_BPF_CMD_SHOW,
	DF_BPF_CMD_REPLACE,
	DF_BPF_CMD_FLUSH,
	DF_BPF_CMD_PRINT,
	DF_BPF_CMD_FIND,
	DF_BPF_CMD_HELP,
} df_bpf_cmd_t;

struct df_bpf_conf {
	int af;
	int verbose;
	int stats;
	int count;
	unsigned int top;

	// For datadump config
	int interval;
	int timeout;
	const char *timeout_arg;
	u32 older_than;
	int pid;
	int fd;
	int l7_proto;
	char *ip;
	unsigned int port;
	bool port_set;

	// For search datadump files
	char *match_str;
	bool is_all_files;
	char *file_name;
	unsigned int start_line;
	unsigned int end_line;

	char *comm_str;
	bool color;
	bool only_stdout;
	char *obj;
	df_bpf_cmd_t cmd;
	int argc;
	char **argv;
};

struct df_bpf_obj {
	char *name;
	void *param;

	void (*help) (void);
	/* @conf is used to passing general config like af, verbose, ...
	 * we have obj.parse() to handle obj specific parameters. */
	int (*do_cmd) (struct df_bpf_obj * obj, df_bpf_cmd_t cmd,
		       struct df_bpf_conf * conf);
	/* the parser can be used to parse @conf into @param */
	int (*parse) (struct df_bpf_obj * obj, struct df_bpf_conf * conf);
	int (*check) (const struct df_bpf_obj * obj, df_bpf_cmd_t cmd);
};

static void tracer_help(void)
{
	fprintf(stderr, "Usage:\n" "    %s tracer show\n", DF_BPF_NAME);
}

static void socktrace_help(void)
{
	fprintf(stderr,
		"Usage:\n"
		"    %s socktrace show\n"
		"    %s socktrace get --pid <PID> --fd <FD>\n",
		DF_BPF_NAME, DF_BPF_NAME);
}

static void match_pids_help(void)
{
	fprintf(stderr, "Print match pids to log\n");
	fprintf(stderr, "Usage:\n" "    %s match_pids print\n", DF_BPF_NAME);
	fprintf(stderr, "For example:\n");
	fprintf(stderr, "    %s match_pids print\n", DF_BPF_NAME);
}

static void proc_cache_reclaim_help(void)
{
	fprintf(stderr,
		"Show process caches waiting for deferred reclamation\n"
		"Usage:\n"
		"    %s proc-cache-reclaim show [--older-than <SECONDS>]\n"
		"Options:\n"
		"    --older-than: list entries waiting longer than this value"
		" (default: %d seconds)\n",
		DF_BPF_NAME, PROC_CACHE_RECLAIM_OLDER_THAN_DEF);
}

static void cpdbg_help(void)
{
	fprintf(stderr,
		"Continuous profiler debug: profiler data output to agent log\n");
	fprintf(stderr, "Usage:\n" "    %s cpdbg {on|off} [OPTIONS]\n",
		DF_BPF_NAME);
	fprintf(stderr, "Options:\n");
	fprintf(stderr,
		"    '-t, --timeout':      set profiler debug timout. Unit: second\n");
	fprintf(stderr, "For example:\n");
	fprintf(stderr, "    %s cpdbg on --timeout 60\n", DF_BPF_NAME);
	fprintf(stderr, "    %s cpdbg off\n", DF_BPF_NAME);
}

static void memleak_help(void)
{
	fprintf(stderr, "Usage:\n"
		"    %s memleak on [-p PID] [-t DURATION]\n"
		"    %s memleak off\n"
		"    %s memleak show [--top N]\n"
		"Without a PID, on traces the agent. Without a duration it runs until off.\n"
		"Duration units: ms, s, m, h, d (e.g. 1s, 2m, 1.5h).\n"
		"Off or timeout generates the final report in the background.\n"
		"Show reads the ready report or starts generation; run show again if generating.\n"
		"--top N shows the N largest groups by outstanding bytes.\n",
		DF_BPF_NAME, DF_BPF_NAME, DF_BPF_NAME);
}

static void datadump_help(void)
{
	fprintf(stderr,
		"Usage:\n" "    %s datadump {on|off|ls|clear|find} [OPTIONS]\n",
		DF_BPF_NAME);
	fprintf(stderr,
		"    %s datadump set pid PID comm COMM proto PROTO_NUM\n",
		DF_BPF_NAME);
	fprintf(stderr, "PROTO_NUM:\n");
	fprintf(stderr, "    0:   PROTO_ALL\n");
	fprintf(stderr, "    1:   PROTO_OTHER\n");
	fprintf(stderr, "    20:  PROTO_HTTP1\n");
	fprintf(stderr, "    21:  PROTO_HTTP2\n");
	fprintf(stderr, "    40:  PROTO_DUBBO\n");
	fprintf(stderr, "    43:  PROTO_SOFARPC\n");
	fprintf(stderr, "    45:  PROTO_BRPC\n");
	fprintf(stderr, "    46:  PROTO_TARS\n");
	fprintf(stderr, "    47:  PROTO_SOME_IP\n");
	fprintf(stderr, "    48:  PROTO_ISO8583\n");
	fprintf(stderr, "    60:  PROTO_MYSQL\n");
	fprintf(stderr, "    61:  PROTO_POSTGRESQL\n");
	fprintf(stderr, "    62:  PROTO_ORACLE\n");
	fprintf(stderr, "    64:  PROTO_SQL_SERVER\n");
	fprintf(stderr, "    80:  PROTO_REDIS\n");
	fprintf(stderr, "    81:  PROTO_MONGO\n");
	fprintf(stderr, "    82:  PROTO_MEMCACHED\n");
	fprintf(stderr, "    100: PROTO_KAFKA\n");
	fprintf(stderr, "    101: PROTO_MQTT\n");
	fprintf(stderr, "    102: PROTO_AMQP\n");
	fprintf(stderr, "    103: PROTO_OPENWIRE\n");
	fprintf(stderr, "    104: PROTO_NATS\n");
	fprintf(stderr, "    105: PROTO_PULSAR\n");
	fprintf(stderr, "    106: PROTO_ZMTP\n");
	fprintf(stderr, "    108: PROTO_WEBSPHEREMQ\n");
	fprintf(stderr, "    120: PROTO_DNS\n");
	fprintf(stderr, "    121: PROTO_TLS\n");
	fprintf(stderr, "    127: PROTO_CUSTOM\n");
	fprintf(stderr, "    199: PROTO_DPDK_PKT\n");
	fprintf(stderr, "PID:\n");
	fprintf(stderr, "    0:   all process/thread\n");
	fprintf(stderr, "COMM:\n");
	fprintf(stderr,
		"    '':  The process name or thread name is not restricted.\n");
	fprintf(stderr, "Options:\n");
	fprintf(stderr, "    '-O, --only-stdout':  dump to stdout only.\n");
	fprintf(stderr,
		"    '-t, --timeout':      set datadump timout. Unit: second\n");
	fprintf(stderr, "For example:\n");
	fprintf(stderr, "    %s datadump set pid 4567 comm curl proto 0\n",
		DF_BPF_NAME);
	fprintf(stderr, "    %s datadump set pid 4567 comm '' proto 20\n",
		DF_BPF_NAME);
	fprintf(stderr, "    %s datadump on --timeout 60\n", DF_BPF_NAME);
	fprintf(stderr, "    %s datadump on --only-stdout --timeout 60\n",
		DF_BPF_NAME);
	fprintf(stderr, "    %s datadump off\n", DF_BPF_NAME);
	fprintf(stderr, "    %s datadump ls\n", DF_BPF_NAME);
	fprintf(stderr, "    %s datadump clear\n", DF_BPF_NAME);
	fprintf(stderr, "    %s datadump find <Match string>\n", DF_BPF_NAME);
	fprintf(stderr,
		"    %s datadump set --pid 1234 --comm nginx --l7-proto 20 --ipaddr 127.0.0.1 --port 53\n",
		DF_BPF_NAME);
	fprintf(stderr, "    %s datadump find --match-str nginx\n",
		DF_BPF_NAME);
	fprintf(stderr,
		"    %s datadump find --match-str nginx --file-name datadump-1.log --start-line 1 --end-line 1000\n",
		DF_BPF_NAME);
	fprintf(stderr,
		"    %s datadump find --file-name datadump-1.log --start-line 1 --end-line 1000\n",
		DF_BPF_NAME);
	fprintf(stderr, "    %s datadump find --match-str nginx --all-files\n",
		DF_BPF_NAME);
}

static unsigned int count_lines_in_file(const char *filepath)
{
	FILE *fp = fopen(filepath, "r");
	if (!fp) {
		fprintf(stderr, "Failed to open file '%s': %s\n", filepath,
			strerror(errno));
		return -1;
	}

	unsigned int lines = 0;
	char buf[64 * 1024];

	while (fgets(buf, sizeof(buf), fp)) {
		lines++;
	}

	if (ferror(fp)) {
		fprintf(stderr, "Error reading file '%s'\n", filepath);
		fclose(fp);
		return -1;
	}

	fclose(fp);
	return lines;
}

#define DATADUMP_PREFIX "datadump-"
#define LOG_PREFIX "deepflow-agent_rCURRENT"
static int display_files(const char *prefix, const char *path)
{
	DIR *dir = opendir(path);
	if (!dir) {
		fprintf(stderr, "Failed to open directory '%s': %s\n",
			path, strerror(errno));
		return -1;
	}

	struct dirent *entry;
	char filepath[PATH_MAX];

	printf("%-43s %-12s %-21s %s\n", "Filename", "Size(Bytes)",
	       "Last Modified", "Lines");

	while ((entry = readdir(dir)) != NULL) {
		// Skip files that do not match the filename pattern
		if ((strncmp
		     (entry->d_name, DATADUMP_PREFIX,
		      strlen(DATADUMP_PREFIX)) != 0) && (strncmp
							 (entry->d_name,
							  LOG_PREFIX,
							  strlen(LOG_PREFIX)) !=
							 0))
			continue;

		// Concatenate full path while preventing buffer overflow
		if (snprintf
		    (filepath, sizeof(filepath), "%s/%s", path,
		     entry->d_name) >= (int)sizeof(filepath)) {
			fprintf(stderr, "File path too long: %s/%s\n",
				path, entry->d_name);
			continue;
		}

		struct stat st;
		if (stat(filepath, &st) == -1) {
			fprintf(stderr, "Failed to stat file '%s': %s\n",
				filepath, strerror(errno));
			continue;
		}

		if (!S_ISREG(st.st_mode))
			continue;

		char timebuf[64];
		struct tm tm_info;
		if (!localtime_r(&st.st_mtime, &tm_info)) {
			fprintf(stderr,
				"Failed to convert time for file '%s'\n",
				filepath);
			continue;
		}
		if (strftime
		    (timebuf, sizeof(timebuf), "%Y-%m-%d %H:%M:%S",
		     &tm_info) == 0) {
			fprintf(stderr, "Failed to format time for file '%s'\n",
				filepath);
			continue;
		}

		int lines = count_lines_in_file(filepath);
		if (lines < 0) {
			lines = 0;
		}

		snprintf(filepath, sizeof(filepath), "%s%s", prefix,
			 entry->d_name);
		printf("%-43s %-12ld %-21s %u\n", filepath, (long)st.st_size,
		       timebuf, lines);
	}

	closedir(dir);
	return 0;
}

static int delete_datadump_files(void)
{
	DIR *dir = opendir(DATADUMP_SAVE_DIR);
	if (!dir) {
		fprintf(stderr, "Failed to open directory '%s': %s\n",
			DATADUMP_SAVE_DIR, strerror(errno));
		return -1;
	}

	struct dirent *entry;
	char filepath[PATH_MAX];
	int ret = 0, count = 0;

	while ((entry = readdir(dir)) != NULL) {
		if (strncmp
		    (entry->d_name, DATADUMP_PREFIX,
		     strlen(DATADUMP_PREFIX)) != 0)
			continue;

		if (snprintf
		    (filepath, sizeof(filepath), "%s/%s", DATADUMP_SAVE_DIR,
		     entry->d_name) >= (int)sizeof(filepath)) {
			fprintf(stderr, "File path too long: %s/%s\n",
				DATADUMP_SAVE_DIR, entry->d_name);
			continue;
		}

		struct stat st;
		if (stat(filepath, &st) == -1) {
			fprintf(stderr, "Failed to stat file '%s': %s\n",
				filepath, strerror(errno));
			continue;
		}

		if (!S_ISREG(st.st_mode))
			continue;

		if (unlink(filepath) == -1) {
			fprintf(stderr, "Failed to delete file '%s': %s\n",
				filepath, strerror(errno));
			ret = -1;
		} else {
			count++;
			printf("Deleted file: %s\n", filepath);
		}
	}

	closedir(dir);
	printf("Deleted datadump files completed, a total of %d files were"
	       " deleted.\n", count);
	return ret;
}

static int __exec_command(const char *cmd, const char *args)
{
	FILE *fp;
	int rc = 0;
	char cmd_buf[CMD_BUF_SZ * 2];
	snprintf(cmd_buf, sizeof(cmd_buf), "%s %s", cmd, args);
	fp = popen(cmd_buf, "r");
	if (NULL == fp) {
		fprintf(stderr, "%s '%s' execute error,[%s]\n",
			__func__, cmd_buf, strerror(errno));
		return -1;
	}

	char buffer[8192];
	while (fgets(buffer, sizeof(buffer), fp) != NULL) {
		fprintf(stdout, "%s", buffer);
		fflush(stdout);
	}

	rc = pclose(fp);
	if (-1 == rc) {
		fprintf(stderr, "pclose error, '%s' error:%s\n",
			cmd_buf, strerror(errno));
	} else {
		if (WIFEXITED(rc)) {
			return WEXITSTATUS(rc);
		} else if (WIFSIGNALED(rc)) {
			fprintf(stdout,
				"'%s' abnormal termination,signal number %d\n",
				cmd_buf, WTERMSIG(rc));
		} else if (WIFSTOPPED(rc)) {
			fprintf(stdout,
				"'%s' process stopped, signal number %d\n",
				cmd_buf, WSTOPSIG(rc));
		}
	}

	return -1;
}

static void tracer_dump(struct bpf_tracer_param *param)
{
	struct bpf_tracer_param *btp = param;
	struct rx_queue_info *rx_q;
	printf("%-18s %s\n", "Tracer", btp->name);	//, sizeof(btp->name), "%s", t->name);
	printf("%-18s %s\n", "Bpf buffer", btp->bpf_load_name);
	printf("%-18s %d\n", "Workers", btp->dispatch_workers_nr);
	printf("%-18s %d\n", "Perf-Pages-Count", btp->perf_pg_cnt);
	printf("%-18s %" PRIu64 "\n", "Events Lost", btp->lost);
	printf("%-18s %d\n", "Probes Count", btp->probes_count);
	printf("%-18s %s\n", "State", get_tracer_state_name(btp->state));
	printf("%-18s %d\n", "Adapt", btp->adapt_success);
	printf("%-18s %d\n", "data_limit_max", btp->data_limit_max);
	printf("\n-------------------- Queue ---------------------------\n");
	int j;
	uint64_t enqueue_nr, enqueue_lost, burst_count, heap_get_failed,
	    dequeue_nr;
	enqueue_nr = enqueue_lost = burst_count = heap_get_failed = dequeue_nr =
	    0;
	for (j = 0; j < btp->dispatch_workers_nr; j++) {
		rx_q = &btp->rx_queues[j];
		printf
		    ("worker %d for queue, de %" PRIu64 " en %" PRIu64 " lost %"
		     PRIu64 " alloc failed %" PRIu64 " burst %" PRIu64
		     " queue size %u cap %u\n", j, rx_q->dequeue_nr,
		     rx_q->enqueue_nr, rx_q->enqueue_lost,
		     rx_q->heap_get_failed, rx_q->burst_count, rx_q->queue_size,
		     rx_q->ring_capacity);
		heap_get_failed += rx_q->heap_get_failed;
		dequeue_nr += rx_q->dequeue_nr;
		enqueue_nr += rx_q->enqueue_nr;
		enqueue_lost += rx_q->enqueue_lost;
		burst_count += rx_q->burst_count;
	}

	printf
	    ("\nSUM dequeue %" PRIu64 " enqueue %" PRIu64 " lost %" PRIu64
	     " alloc failed %" PRIu64 " burst count %" PRIu64 "\n", dequeue_nr,
	     enqueue_nr, enqueue_lost, heap_get_failed, burst_count);

	fflush(stdout);

	printf("\n-------------------- Protocol ------------------------\n");
	for (j = 0; j < PROTO_NUM; j++) {
		if (btp->proto_stats[j] > 0) {
			printf("- %-10s(%d) %" PRIu64 "\n",
			       get_proto_name((uint16_t) j),
			       j, btp->proto_stats[j]);
		}
	}

	printf("\n");
}

/* *INDENT-OFF* */
static void offset_dump(int cpu, bpf_offset_param_t *param)
{
	printf("----------------------------------\n");
	printf("cpu: \t%d\n", cpu);
	printf("ready: \t%d\n", param->ready);
	printf("task__files_offset: \t0x%x\n", param->task__files_offset);
	printf("sock__flags_offset: \t0x%x\n", param->sock__flags_offset);
	printf("tcp_sock__copied_seq_offset: \t0x%x\n",
	       param->tcp_sock__copied_seq_offset);
	printf("tcp_sock__write_seq_offset: \t0x%x\n\n",
	       param->tcp_sock__write_seq_offset);
}
/* *INDENT-ON* */

static inline int msg_send(int clt_fd,
			   const struct tracer_sock_msg *hdr,
			   const char *data, int data_len)
{
	int len, res;

	if (!hdr) {
		fprintf(stderr, "[%s] empty socket msg header\n", __func__);
		return -1;
	}

	len = sizeof(struct tracer_sock_msg);
	res = sendn(clt_fd, hdr, len, MSG_NOSIGNAL);
	if (len != res) {
		fprintf(stderr,
			"[%s] socket msg header send error -- %d/%d sent\n",
			__func__, res, len);
		return -1;
	}

	if (data && data_len) {
		res = sendn(clt_fd, data, data_len, MSG_NOSIGNAL);
		if (data_len != res) {
			fprintf(stderr,
				"[%s] socket msg body send error -- %d/%d sent\n",
				__func__, res, data_len);
			return -1;
		}
	}

	return 0;
}

static inline int msg_recv(int clt_fd, struct tracer_sock_msg_reply *reply_hdr,
			   void **out, size_t * out_len)
{
	void *msg = NULL;
	int len, res;

	if (!reply_hdr) {
		fprintf(stderr, "[%s] empty reply msg pointer\n", __func__);
		return -1;
	}

	if (out)
		*out = NULL;
	if (out_len)
		*out_len = 0;

	len = sizeof(struct tracer_sock_msg_reply);
	memset(reply_hdr, 0, len);
	res = readn(clt_fd, reply_hdr, len);
	if (len != res) {
		fprintf(stderr,
			"[%s] socket msg header recv error -- %d/%d recieved\n",
			__func__, res, len);
		return -1;
	}

	if (reply_hdr->errcode) {
		fprintf(stderr,
			"[%s] errcode set in socket msg#%d header: %s(%d)\n",
			__func__, reply_hdr->id, reply_hdr->errstr,
			reply_hdr->errcode);
		return reply_hdr->errcode;
	}

	if (reply_hdr->len > 0) {
		msg = malloc(reply_hdr->len);
		if (NULL == msg) {
			fprintf(stderr, "[%s] no memory\n", __func__);
			return -1;
		}

		res = readn(clt_fd, msg, reply_hdr->len);
		if (res != reply_hdr->len) {
			fprintf(stderr,
				"[%s] socket msg body recv error -- %d/%d recieved\n",
				__func__, res, (int)reply_hdr->len);
			free(msg);
			return -1;
		}
	}

	if (SOCKOPT_VERSION != reply_hdr->version) {
		fprintf(stderr, "[%s] socket msg version not match\n",
			__func__);
		if (reply_hdr->len > 0)
			free(msg);
		return -1;
	}

	if (out && out_len) {
		*out = msg;
		*out_len = reply_hdr->len;
	} else if (reply_hdr->len > 0) {
		free(msg);
		if (out)
			*out = NULL;
		if (out_len)
			*out_len = 0;
	}

	return 0;
}

static int sockopt_send(enum sockopt_type type, sockoptid_t cmd, const void *in,
			size_t in_len)
{
	struct tracer_sock_msg *msg;
	struct sockaddr_un clt_addr;
	int clt_fd;
	int res;
	size_t msg_len;

	memset(&clt_addr, 0, sizeof(struct sockaddr_un));
	clt_addr.sun_family = AF_UNIX;
	strncpy(clt_addr.sun_path, UNIX_DOMAIN_DEF,
		sizeof(clt_addr.sun_path) - 1);

	msg_len = sizeof(struct tracer_sock_msg);
	msg = malloc(msg_len);
	if (NULL == msg) {
		fprintf(stderr, "[%s] no memory\n", __func__);
		return -1;
	}

	clt_fd = socket(PF_UNIX, SOCK_STREAM, 0);
	res = connect(clt_fd, (struct sockaddr *)&clt_addr, sizeof(clt_addr));
	if (-1 == res) {
		fprintf(stderr, "[%s] socket msg connection error: %s\n",
			__func__, strerror(errno));
		free(msg);
		return -1;
	}

	memset(msg, 0, msg_len);
	msg->version = SOCKOPT_VERSION;
	msg->id = cmd;
	msg->type = type;
	msg->len = in_len;
	res = msg_send(clt_fd, msg, in, in_len);

	free(msg);
	msg = NULL;

	if (res) {
		close(clt_fd);
		return -1;
	}

	return clt_fd;
}

int df_bpf_getsockopt(sockoptid_t cmd, const void *in, size_t in_len,
		      void **out, size_t * out_len)
{
	struct tracer_sock_msg_reply reply_hdr;
	int clt_fd, res;

	if (NULL == out || NULL == out_len) {
		fprintf(stderr, "[%s] no pointer for info return\n", __func__);
		return -1;
	}
	*out = NULL;
	*out_len = 0;

	if ((clt_fd = sockopt_send(SOCKOPT_GET, cmd, in, in_len)) <= 0) {
		return -1;
	}
	res = msg_recv(clt_fd, &reply_hdr, out, out_len);
	if (res) {
		close(clt_fd);
		return -1;
	}

	if (reply_hdr.errcode) {
		fprintf(stderr, "[%s] Server error: %s\n", __func__,
			reply_hdr.errstr);
		close(clt_fd);
		return reply_hdr.errcode;
	}

	close(clt_fd);
	return 0;
}

int df_bpf_setsockopt(sockoptid_t cmd, const void *in, size_t in_len)
{
	struct tracer_sock_msg_reply reply_hdr;
	int clt_fd, res;
	if ((clt_fd = sockopt_send(SOCKOPT_SET, cmd, in, in_len)) <= 0) {
		return -1;
	}

	res = msg_recv(clt_fd, &reply_hdr, NULL, NULL);
	if (res) {
		close(clt_fd);
		return -1;
	}

	if (reply_hdr.errcode) {
		fprintf(stderr, "[%s] Server error: %s\n", __func__,
			reply_hdr.errstr);
		close(clt_fd);
		return reply_hdr.errcode;
	}

	close(clt_fd);
	return 0;
}

static inline void df_bpf_sockopt_msg_free(void *msg)
{
	free(msg);
	msg = NULL;
}

static inline void get_kernel_version(char *buf)
{
	int major, minor, rev, num;
	fetch_kernel_version(&major, &minor, &rev, &num);
	snprintf(buf, LINUX_VER_LEN, "Linux %d.%d.%d-%d\n",
		 major, minor, rev, num);
}

static const char *proc_use_reason_name(u32 reason)
{
	switch (reason) {
	case PROC_USE_INC_REASON_HASH_QUERY:
		return "HASH_QUERY";
	case PROC_USE_INC_REASON_JAVA_TAST:
		return "JAVA_TAST";
	case PROC_USE_INC_REASON_UNKNOWN:
	default:
		return "UNKNOWN";
	}
}

static void format_accounted_bytes(u64 bytes, char *buf, size_t size)
{
	if (bytes >= 1024ULL * 1024ULL)
		snprintf(buf, size, "%.2f MiB",
			 (double)bytes / (1024.0 * 1024.0));
	else if (bytes >= 1024ULL)
		snprintf(buf, size, "%.2f KiB", (double)bytes / 1024.0);
	else
		snprintf(buf, size, "%" PRIu64 " B", bytes);
}

static void format_start_time(u64 start_time_msecs, char *buf, size_t size)
{
	struct tm tm_info;
	time_t seconds = (time_t)(start_time_msecs / 1000ULL);
	char date_time[32];

	if (start_time_msecs == 0 || localtime_r(&seconds, &tm_info) == NULL ||
	    strftime(date_time, sizeof(date_time), "%Y-%m-%d %H:%M:%S",
		     &tm_info) == 0) {
		snprintf(buf, size, "unknown");
		return;
	}

	snprintf(buf, size, "%s.%03u", date_time,
		 (unsigned int)(start_time_msecs % 1000ULL));
}

static int proc_cache_reclaim_do_cmd(struct df_bpf_obj *obj,
				      df_bpf_cmd_t cmd,
				      struct df_bpf_conf *conf)
{
	struct proc_cache_reclaim_request request = {
		.older_than_secs = conf->older_than,
	};
	struct proc_cache_reclaim_stats *stats = NULL;
	size_t size, expected_size;
	char waiting_memory[32], overdue_memory[32], hash_memory_limit[32];
	double usage;
	int err;

	if (cmd != DF_BPF_CMD_SHOW || conf->argc != 0)
		return ETR_NOTSUPP;

	err = df_bpf_getsockopt(SOCKOPT_GET_PROC_CACHE_RECLAIM,
				&request, sizeof(request), (void **)&stats, &size);
	if (err != ETR_OK)
		return err;
	if (stats == NULL || size < sizeof(*stats) ||
	    stats->entry_count >
	    (SIZE_MAX - sizeof(*stats)) / sizeof(stats->entries[0])) {
		fprintf(stderr, "corrupted response.\n");
		df_bpf_sockopt_msg_free(stats);
		return ETR_INVAL;
	}

	expected_size = sizeof(*stats) +
	    (size_t)stats->entry_count * sizeof(stats->entries[0]);
	if (size != expected_size ||
	    stats->entry_count != stats->returned_count ||
	    stats->returned_count > stats->matched_count ||
	    stats->matched_count != stats->overdue_count ||
	    stats->entry_count > PROC_CACHE_RECLAIM_MAX_ENTRIES ||
	    stats->truncated != (stats->matched_count > stats->returned_count)) {
		fprintf(stderr, "corrupted response.\n");
		df_bpf_sockopt_msg_free(stats);
		return ETR_INVAL;
	}

	format_accounted_bytes(stats->waiting_accounted_bytes,
			       waiting_memory, sizeof(waiting_memory));
	format_accounted_bytes(stats->overdue_accounted_bytes,
			       overdue_memory, sizeof(overdue_memory));
	format_accounted_bytes(stats->hash_memory_limit_bytes,
			       hash_memory_limit, sizeof(hash_memory_limit));
	usage = stats->total_limit == 0 ? 0.0 :
	    (double)stats->total_count * 100.0 / (double)stats->total_limit;
	printf("Proc cache reclamation:\n");
	printf("  active_count:             %" PRIu64 "\n",
	       stats->active_count);
	printf("  retired_count:            %" PRIu64 "\n",
	       stats->waiting_count);
	printf("  total_count:              %" PRIu64 "\n",
	       stats->total_count);
	printf("  total_limit:              %" PRIu64 "\n",
	       stats->total_limit);
	printf("  usage:                    %.2f%%\n", usage);
	printf("  admission_paused:         %s\n",
	       stats->admission_paused ? "yes" : "no");
	printf("  rejected_total:           %" PRIu64 "\n",
	       stats->rejected_total);
	printf("  reclaimed_total:          %" PRIu64 "\n",
	       stats->reclaimed_total);
	printf("  oldest_wait:              %" PRIu64 " s\n",
	       stats->oldest_wait_secs);
	printf("  hash_memory_limit:        %s\n", hash_memory_limit);
	printf("  retired_accounted_memory: %s\n", waiting_memory);
	printf("  older_than:               %u s\n", stats->older_than_secs);
	printf("  overdue_total:            %" PRIu64 "\n",
	       stats->overdue_count);
	printf("  overdue_accounted_memory: %s\n", overdue_memory);
	printf("  matched_count:            %" PRIu64 "\n",
	       stats->matched_count);
	printf("  returned_count:           %u\n", stats->returned_count);
	printf("  truncated:                %s\n",
	       stats->truncated ? "yes" : "no");

	if (stats->entry_count == 0) {
		printf("\nNo proc cache has waited longer than %u seconds.\n",
		       stats->older_than_secs);
	} else {
		u32 i;
		printf("\n%-10s %-16s %-8s %-10s %-23s %-12s %-9s %s\n",
		       "PID", "COMM", "USE", "WAIT(s)", "START_TIME",
		       "MEMORY", "SYMCACHE", "LAST_INC_REASON");
		for (i = 0; i < stats->entry_count; i++) {
			struct proc_cache_reclaim_entry *entry =
			    &stats->entries[i];
			char memory[32];
			char start_time[32];
			format_accounted_bytes(entry->accounted_bytes,
					       memory, sizeof(memory));
			format_start_time(entry->start_time_msecs,
					  start_time, sizeof(start_time));
			printf("%-10d %-16s %-8" PRIu64 " %-10" PRIu64
			       " %-23s %-12s %-9s %s\n",
			       entry->pid, entry->comm, entry->use,
			       entry->wait_secs, start_time, memory,
			       entry->has_syms_cache ? "yes" : "no",
			       proc_use_reason_name(entry->use_reason));
		}
		if (stats->truncated)
			printf("\nOnly the first %u matching entries are shown.\n",
			       stats->returned_count);
	}

	printf("\nNote: total_count includes active, initializing, "
	       "proc_event_ring, and retired objects.\n");
	printf("Retired BCC symbol caches are reclaimed independently; "
	       "SYMCACHE=yes means resolver cleanup is still pending.\n");
	printf("Accounted memory excludes BCC symbol-cache internals, allocator "
	       "overhead, hash growth/fragmentation, and shared mount-cache "
	       "memory.\n");
	df_bpf_sockopt_msg_free(stats);
	return ETR_OK;
}

static int socktrace_do_cmd(struct df_bpf_obj *obj, df_bpf_cmd_t cmd,
			    struct df_bpf_conf *conf)
{
	struct bpf_socktrace_params *sk_trace_params = NULL;
	struct bpf_offset_param_array *array = NULL;
	size_t size, i;
	int err;
	struct socktrace_msg msg = { 0 };
	char linux_ver_str[LINUX_VER_LEN];
	memset((void *)linux_ver_str, 0, sizeof(linux_ver_str));
	get_kernel_version(linux_ver_str);
	printf("\n\033[0;33;mLinux Version: %s\033[0m\n", linux_ver_str);

	switch (conf->cmd) {
	case DF_BPF_CMD_SHOW:
		msg.pid = conf->pid;
		msg.fd = conf->fd;
		err =
		    df_bpf_getsockopt(SOCKOPT_GET_SOCKTRACE_SHOW, &msg,
				      sizeof(msg), (void **)&sk_trace_params,
				      &size);
		if (err != 0)
			return err;

		if (sk_trace_params == NULL)
			return ETR_INVAL;

		array = &sk_trace_params->offset_array;

		if (size < sizeof(*sk_trace_params)
		    || size != sizeof(*sk_trace_params) +
		    array->count * sizeof(bpf_offset_param_t)) {
			fprintf(stderr, "corrupted response.\n");
			df_bpf_sockopt_msg_free(sk_trace_params);
			return ETR_INVAL;
		}

		printf
		    ("The socket information for process ID %d, socket fd %d is as follows:\n",
		     msg.pid, msg.fd);
		printf("  socket_id:\t%lu\n", sk_trace_params->socket_id);
		printf("  seq:\t\t%lu\n", sk_trace_params->seq);
		printf("  l7_proto:\t%u(%s)\n", sk_trace_params->l7_proto,
		       get_proto_name(sk_trace_params->l7_proto));
		printf("  data_source:\t%u\n", sk_trace_params->data_source);
		printf("  direction:\t%u\n", sk_trace_params->direction);
		printf("  pre_direction:\t%u\n",
		       sk_trace_params->pre_direction);
		printf("  is_tls:\t\t%d\n", sk_trace_params->is_tls);
		printf("  peer_fd:\t%u\n", sk_trace_params->peer_fd);
		printf("  prev_data_len:\t%u\n",
		       sk_trace_params->prev_data_len);
		printf("  allow_reassembly:\t%d\n",
		       sk_trace_params->allow_reassembly);
		printf("  finish_reasm:\t%d\n", sk_trace_params->finish_reasm);
		printf("  force_reasm:\t%d\n", sk_trace_params->force_reasm);
		printf("  no_trace:\t%d\n", sk_trace_params->no_trace);
		printf("  reasm_bytes:\t%u\n", sk_trace_params->reasm_bytes);
		printf("  update_time:\t%u\n\n", sk_trace_params->update_time);
		printf("Monitoring information:\n");
		printf("  kern_socket_map_max:\t%u\n",
		       sk_trace_params->kern_socket_map_max);
		printf("  kern_socket_map_used:\t%u\n",
		       sk_trace_params->kern_socket_map_used);
		printf("  kern_trace_map_max:\t%u\n",
		       sk_trace_params->kern_trace_map_max);
		printf("  kern_trace_map_used:\t%u\n",
		       sk_trace_params->kern_trace_map_used);
		printf("  proc_exec_event_count:\t%lu\n",
		       sk_trace_params->proc_exec_event_count);
		printf("  proc_exit_event_count:\t%lu\n",
		       sk_trace_params->proc_exit_event_count);
		printf("  datadump_enable:\t%s\n",
		       sk_trace_params->datadump_enable ? "true" : "false");
		printf("  datadump_pid:\t%d\n", sk_trace_params->datadump_pid);
		printf("  datadump_proto:\t%d\n",
		       sk_trace_params->datadump_proto);
		printf("  datadump_port:\t%d\n",
		       sk_trace_params->datadump_port);
		printf("  datadump_comm:\t%s\n",
		       sk_trace_params->datadump_comm);
		printf("  datadump_ipaddr:\t%s\n",
		       sk_trace_params->datadump_ipaddr);
		printf("  datadump_file_path:\t%s\n\n",
		       sk_trace_params->datadump_file_path);

		printf("  tracer_state:\t%s\n\n",
		       get_tracer_state_name(sk_trace_params->tracer_state));

		for (i = 0; i < array->count; i++) {
			if (array->offsets[i].ready != 1)
				offset_dump(i, &array->offsets[i]);
		}

		printf("CPUs: %d\n", array->count);

		offset_dump(i - 1, &array->offsets[i - 1]);

		df_bpf_sockopt_msg_free(sk_trace_params);
		return ETR_OK;
	default:
		return ETR_NOTSUPP;
	}
}

static int match_pids_do_cmd(struct df_bpf_obj *obj, df_bpf_cmd_t cmd,
			     struct df_bpf_conf *conf)
{
	switch (conf->cmd) {
	case DF_BPF_CMD_PRINT:
		if (df_bpf_setsockopt(SOCKOPT_PRINT_MATCH_PIDS, NULL, 0) == 0) {
			printf("Success.\n");
		} else {
			printf("Failed.\n");
		}
		break;

	default:
		return ETR_NOTSUPP;
	}

	return ETR_OK;
}

static int datadump_do_cmd(struct df_bpf_obj *obj, df_bpf_cmd_t cmd,
			   struct df_bpf_conf *conf)
{
	switch (conf->cmd) {
	case DF_BPF_CMD_ON:
	case DF_BPF_CMD_OFF:
	case DF_BPF_CMD_SET:
		{
			struct datadump_msg msg;
			memset(msg.comm, 0, sizeof(msg.comm));
			msg.is_params = false;
			msg.only_stdout = conf->only_stdout;
			msg.timeout = conf->timeout;
			if (conf->cmd == DF_BPF_CMD_ON
			    || conf->cmd == DF_BPF_CMD_OFF) {
				if (conf->argc != 0) {
					obj->help();
					return ETR_NOTSUPP;
				}
				if (conf->cmd == DF_BPF_CMD_ON) {
					msg.enable = true;
					if (msg.timeout == 0) {
						printf
						    ("Miss --timeout setting.\n");
						return ETR_NOTSUPP;
					}
					printf("Set datadump on, timeout %ds ",
					       msg.timeout);
				} else {
					msg.enable = false;
					printf("Set datadump off ");
				}
			} else {
				if (conf->argc == 0) {
					msg.is_params = true;
					msg.pid = conf->pid;
					msg.proto = conf->l7_proto;
					msg.port = conf->port;
					if (conf->comm_str)
						snprintf(msg.comm, sizeof(msg.comm), "%s", conf->comm_str);
					else
						msg.comm[0] = '\0';

					if (conf->ip)
						snprintf(msg.ipaddr, sizeof(msg.ipaddr), "%s", conf->ip);
					else
						msg.ipaddr[0] = '\0';

					goto conf_finish;
				}

				if (conf->argc != 6
				    || strcmp(conf->argv[0], "pid")
				    || strcmp(conf->argv[2], "comm")
				    || strcmp(conf->argv[4], "proto")) {
					obj->help();
					return ETR_NOTSUPP;
				}

				if (conf->argv[1][0] == '0'
				    && conf->argv[1][1] == '\0') {
					msg.pid = 0;
				} else {
					msg.pid = atoi(conf->argv[1]);
					if (msg.pid <= 0) {
						obj->help();
						return ETR_NOTSUPP;
					}
				}

				if (conf->argv[5][0] == '0'
				    && conf->argv[5][1] == '\0') {
					msg.proto = 0;
				} else {
					msg.proto = atoi(conf->argv[5]);
					if (msg.proto <= 0) {
						obj->help();
						return ETR_NOTSUPP;
					}
				}

				msg.is_params = true;
				memset(msg.comm, 0, sizeof(msg.comm));
				if (strlen(conf->argv[3]) > 0) {
					memcpy(msg.comm, conf->argv[3],
					       sizeof(msg.comm) - 1);
				}
			      conf_finish:
				printf("Set pid %d comm %s proto %d ip %s port %d\n",
				       msg.pid, msg.comm, msg.proto, msg.ipaddr, msg.port);
			}

			if (df_bpf_setsockopt(SOCKOPT_SET_DATADUMP_ADD, &msg,
					      sizeof(msg)) == 0) {
				printf("Success.\n");
			} else {
				printf("Failed.\n");
			}

			break;
		}
	case DF_BPF_CMD_SHOW:
		if (conf->argc != 0) {
			fprintf(stdout, "Invalid params.\n");
		} else {
			display_files("", DATADUMP_SAVE_DIR);
			printf("\n");
			display_files("deepflow-agent/",
				      "/var/log/deepflow-agent");
		}
		break;
	case DF_BPF_CMD_FLUSH:
		if (conf->argc != 0)
			fprintf(stdout, "Invalid params.\n");
		else
			delete_datadump_files();
		break;
	case DF_BPF_CMD_FIND:
		{
			char *match_str = NULL;
			char cmdbuf[CMD_BUF_SZ];
			fprintf(stdout, "conf->argc == %d conf->match_str %s\n",
				conf->argc, conf->match_str);
			if (conf->argc == 0 && conf->match_str != NULL) {
				match_str = conf->match_str;
				goto process_find;
			}

			if (conf->argc != 1) {
				fprintf(stdout, "Invalid params.\n");
				return ETR_NOTSUPP;
			}

			match_str = conf->argv[0];

		      process_find:
			if ((conf->file_name != NULL
			     && strlen(conf->file_name) > 0
			     && (strstr(conf->file_name, "datadump-")
				 || strstr(conf->file_name,
					   "deepflow-agent_rCURRENT")))
			    && conf->start_line > 0 && conf->end_line > 0) {
				if (match_str == NULL) {
					snprintf(cmdbuf, sizeof(cmdbuf),
						 "nl -ba " DATADUMP_SAVE_DIR
						 "/%s | sed -n \"%u,%up\"",
						 conf->file_name,
						 conf->start_line,
						 conf->end_line);
				} else {
					snprintf(cmdbuf, sizeof(cmdbuf),
						 "grep -n \"%s\" "
						 DATADUMP_SAVE_DIR
						 "/%s | sed -n \"%u,%up\"",
						 match_str, conf->file_name,
						 conf->start_line,
						 conf->end_line);

				}
			} else {
				printf("To avoid querying too much data and causing the"
				       " browser page to freeze, please copy the following"
				       " file path into the 'file-name' and fill in the "
				       "'start-line' and 'end-line' numbers:\n");
				display_files("", DATADUMP_SAVE_DIR);
				printf("\n");
				display_files("deepflow-agent/",
					      "/var/log/deepflow-agent");
				return ETR_OK;
				//snprintf(cmdbuf, sizeof(cmdbuf),
				//	 "ls " DATADUMP_SAVE_DIR
				//	 "/datadump-*.log && "
				//	 "grep -n -A 1 \"%s\" %s", match_str,
				//	 conf->is_all_files ? DATADUMP_SAVE_DIR
				//	 "/datadump-*.log" : "$(ls -t "
				//	 DATADUMP_SAVE_DIR
				//	 "/datadump-*.log | head -n 1)");
			}
			printf("%s\n", cmdbuf);
			__exec_command(cmdbuf, "");
		}
		break;
	default:
		return ETR_NOTSUPP;
	}
	return ETR_OK;
}

static int cpdbg_do_cmd(struct df_bpf_obj *obj, df_bpf_cmd_t cmd,
			struct df_bpf_conf *conf)
{
	switch (conf->cmd) {
	case DF_BPF_CMD_ON:
	case DF_BPF_CMD_OFF:
		{
			struct cpdbg_msg msg;
			msg.timeout = conf->timeout;
			if (conf->cmd == DF_BPF_CMD_ON
			    || conf->cmd == DF_BPF_CMD_OFF) {
				if (conf->argc != 0) {
					obj->help();
					return ETR_NOTSUPP;
				}
				if (conf->cmd == DF_BPF_CMD_ON) {
					msg.enable = true;
					if (msg.timeout == 0) {
						printf
						    ("Miss --timeout setting.\n");
						return ETR_NOTSUPP;
					}
					printf("Set cpdbg on, timeout %ds ",
					       msg.timeout);
				} else {
					msg.enable = false;
					printf("Set cpdbg off ");
				}
			} else {
				obj->help();
				return ETR_NOTSUPP;
			}

			if (df_bpf_setsockopt(SOCKOPT_SET_CPDBG_ADD, &msg,
					      sizeof(msg)) == 0) {
				printf("Success.\n");
			} else {
				printf("Failed.\n");
			}

			break;
		}
	default:
		return ETR_NOTSUPP;
	}
	return ETR_OK;
}

static void print_profiler_unwind_fallback(void)
{
	char *message = NULL;
	size_t size = 0;
	int err = df_bpf_getsockopt(SOCKOPT_GET_PROFILER_UNWIND_STATUS, NULL, 0,
				    (void **)&message, &size);
	if (err || size == 0)
		return;
	if (message && message[size - 1] == '\0')
		fputs(message, stdout);
	else
		fprintf(stderr, "Invalid profiler unwind status response.\n");
	df_bpf_sockopt_msg_free(message);
}

static int memleak_duration(const char *arg, uint64_t *ns)
{
	*ns = 0;
	if (!arg)
		return ETR_OK;

	errno = 0;
	char *unit;
	long double number = strtold(arg, &unit);
	if (errno || arg == unit || !(number > 0))
		return ETR_INVAL;

	uint64_t scale;
	if (!*unit || !strcmp(unit, "s"))
		scale = 1000000000ULL;
	else if (!strcmp(unit, "ms"))
		scale = 1000000ULL;
	else if (!strcmp(unit, "m"))
		scale = 60ULL * 1000000000ULL;
	else if (!strcmp(unit, "h"))
		scale = 3600ULL * 1000000000ULL;
	else if (!strcmp(unit, "d"))
		scale = 86400ULL * 1000000000ULL;
	else
		return ETR_INVAL;

	long double value = number * scale;
	/* Keep the conversion in range even when long double has 64-bit precision. */
	if (value < 1 || value >= 0x1p63L)
		return ETR_INVAL;
	*ns = (uint64_t)value;
	return ETR_OK;
}

static int memleak_print_report(FILE *input, FILE *output, unsigned int top)
{
	char *line = NULL;
	size_t capacity = 0;
	unsigned int groups = 0;
	ssize_t length;
	int ret = ETR_OK;
	while ((length = getline(&line, &capacity, input)) >= 0) {
		if (top && groups == top && length == 1 && line[0] == '\n')
			break;
		if (!strncmp(line, "[ ", 2))
			groups++;
		size_t shown, total;
		if (top && !strncmp(line, "Showing ", 8) &&
		    sscanf(line, "Showing %zu of %zu groups", &shown, &total) == 2 && shown > top) {
			if (fprintf(output, "Showing %u of %zu groups\n", top, total) < 0) {
				ret = ETR_IO;
				break;
			}
		} else if (fwrite(line, 1, length, output) != (size_t)length) {
			ret = ETR_IO;
			break;
		}
	}
	if (ferror(input) || (length < 0 && !feof(input)))
		ret = ETR_IO;
	free(line);
	return ret;
}

static int memleak_read_report(const struct memleak_show_reply *reply, unsigned int top)
{
	int fd = open(MEMLEAK_READY_PATH, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (fd < 0) {
		if (errno == ENOENT) {
			puts("memleak report already consumed, run show again");
			return ETR_OK;
		}
		return ETR_IO;
	}
	int ret = ETR_OK;
	if (flock(fd, LOCK_EX | LOCK_NB)) {
		if (errno == EWOULDBLOCK)
			puts("memleak report is being read, run show again");
		else
			ret = ETR_IO;
		goto out;
	}
	struct stat st;
	if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
		ret = ETR_IO;
		goto out;
	}
	if (!st.st_nlink || st.st_dev != reply->device || st.st_ino != reply->inode) {
		puts("memleak report changed, run show again");
		goto out;
	}
	FILE *input = fdopen(fd, "r");
	if (!input) {
		ret = ETR_IO;
		goto out;
	}
	ret = memleak_print_report(input, stdout, top);
	/* 输出成功后，仍持有文件锁时删除已消费的报告。 */
	if (!ret && (fflush(stdout) || unlink(MEMLEAK_READY_PATH)))
		ret = ETR_IO;
	fclose(input);
	return ret;
out:
	close(fd);
	return ret;
}

static int memleak_do_cmd(struct df_bpf_obj *obj, df_bpf_cmd_t cmd,
			  struct df_bpf_conf *conf)
{
	if (conf->argc || (conf->port_set && (!conf->port || conf->port > INT_MAX || conf->pid)) ||
	    (cmd != DF_BPF_CMD_ON && (conf->port_set || conf->pid || conf->timeout_arg)) ||
	    (conf->top && cmd != DF_BPF_CMD_SHOW)) {
		obj->help();
		return ETR_INVAL;
	}

	if (cmd == DF_BPF_CMD_ON || cmd == DF_BPF_CMD_OFF) {
		struct memleak_control request = {
			.enable = cmd == DF_BPF_CMD_ON,
			.pid = conf->pid ? (uint32_t)conf->pid : conf->port,
		};
		uint64_t timeout_ns;
		if (memleak_duration(conf->timeout_arg, &timeout_ns)) {
			fprintf(stderr, "Invalid memleak duration: %s\n", conf->timeout_arg);
			return ETR_INVAL;
		}
		request.timeout_ns = timeout_ns;
		int ret = df_bpf_setsockopt(SOCKOPT_SET_MEMLEAK, &request, sizeof(request));
		if (!ret)
			printf("memleak %s\n", request.enable ? "on" : "off");
		return ret;
	}
	if (cmd != DF_BPF_CMD_SHOW)
		return ETR_NOTSUPP;

	struct memleak_show_reply *reply = NULL;
	uint32_t top = conf->top;
	size_t size = 0;
	int ret = df_bpf_getsockopt(SOCKOPT_GET_MEMLEAK, &top, sizeof(top), (void **)&reply, &size);
	if (ret)
		return ret;
	if (size != sizeof(*reply))
		ret = ETR_INVAL;
	else if (reply->state == MEMLEAK_SHOW_READY)
		ret = memleak_read_report(reply, top);
	else if (reply->state == MEMLEAK_SHOW_EMPTY)
		puts("memleak off (no session)");
	else if (reply->state == MEMLEAK_SHOW_GENERATING)
		puts("memleak report generating, run show again");
	else
		ret = ETR_INVAL;
	df_bpf_sockopt_msg_free(reply);
	return ret;
}

static int tracer_do_cmd(struct df_bpf_obj *obj, df_bpf_cmd_t cmd,
			 struct df_bpf_conf *conf)
{
	struct bpf_tracer_param_array *array;
	size_t size, i;
	int err;

	switch (conf->cmd) {
	case DF_BPF_CMD_SHOW:
		err =
		    df_bpf_getsockopt(SOCKOPT_GET_TRACER_SHOW, NULL,
				      0, (void **)&array, &size);
		if (err != 0)
			return err;

		if (size < sizeof(*array)
		    || size != sizeof(*array) +
		    array->count * sizeof(struct bpf_tracer_param)) {
			fprintf(stderr, "corrupted response.\n");
			df_bpf_sockopt_msg_free(array);
			return ETR_INVAL;
		}

		for (i = 0; i < array->count; i++)
			tracer_dump(&array->tracers[i]);

		df_bpf_sockopt_msg_free(array);
		print_profiler_unwind_fallback();
		return ETR_OK;
	default:
		return ETR_NOTSUPP;
	}
}

struct df_bpf_obj tr_obj = {
	.name = "tracer",
	.help = tracer_help,
	.do_cmd = tracer_do_cmd,
};

struct df_bpf_obj socktrace_obj = {
	.name = "socktrace",
	.help = socktrace_help,
	.do_cmd = socktrace_do_cmd,
};

struct df_bpf_obj datadump_obj = {
	.name = "datadump",
	.help = datadump_help,
	.do_cmd = datadump_do_cmd,
};

struct df_bpf_obj cpdbg_obj = {
	.name = "cpdbg",
	.help = cpdbg_help,
	.do_cmd = cpdbg_do_cmd,
};

struct df_bpf_obj match_pids_obj = {
	.name = "match_pids",
	.help = match_pids_help,
	.do_cmd = match_pids_do_cmd,
};

struct df_bpf_obj proc_cache_reclaim_obj = {
	.name = "proc-cache-reclaim",
	.help = proc_cache_reclaim_help,
	.do_cmd = proc_cache_reclaim_do_cmd,
};

static struct df_bpf_obj memleak_obj = {
	.name = "memleak",
	.help = memleak_help,
	.do_cmd = memleak_do_cmd,
};

static void usage(void)
{
	fprintf(stderr,
		"Usage:\n"
		"    " DF_BPF_NAME " [OPTIONS] OBJECT { COMMAND | help }\n"
		"Parameters:\n"
		"    OBJECT  := { tracer socktrace datadump cpdbg match_pids "
		"proc-cache-reclaim memleak }\n"
		"    COMMAND := { show list set print}\n"
		"Options:\n"
		"    -v, --verbose\n"
		"    -h, --help\n" "    -V, --version\n" "    -C, --color\n");
}

static struct df_bpf_obj *df_bpf_obj_get(const char *name)
{
	if (strcmp(name, "tracer") == 0) {
		return &tr_obj;
	} else if (strcmp(name, "socktrace") == 0) {
		return &socktrace_obj;
	} else if (strcmp(name, "datadump") == 0) {
		return &datadump_obj;
	} else if (strcmp(name, "cpdbg") == 0) {
		return &cpdbg_obj;
	} else if (strcmp(name, "match_pids") == 0) {
		return &match_pids_obj;
	} else if (strcmp(name, "proc-cache-reclaim") == 0) {
		return &proc_cache_reclaim_obj;
	} else if (strcmp(name, "memleak") == 0) {
		return &memleak_obj;
	}

	return NULL;
}

int parse_uint_arg(const char *s, unsigned int *out)
{
	char *end = NULL;
	unsigned long val;

	if (!s || !out || *s == '\0')
		return -EINVAL;

	errno = 0;
	val = strtoul(s, &end, 10);

	if (errno != 0)
		return -errno;

	if (*end != '\0')
		return -EINVAL;

	if (val > UINT_MAX)
		return -ERANGE;

	*out = (unsigned int)val;
	return 0;
}

static int parse_args(int argc, char *argv[], struct df_bpf_conf *conf)
{
	int opt;
	struct df_bpf_obj *obj;
	struct option opts[] = {
		{"verbose", no_argument, NULL, 'v'},
		{"help", no_argument, NULL, 'h'},
		{"version", no_argument, NULL, 'V'},
		{"color", no_argument, NULL, 'C'},
		{"only-stdout", no_argument, NULL, 'O'},
		{"all-files", no_argument, NULL, 'A'},
		{"timeout", required_argument, NULL, 't'},
		{"match-str", required_argument, NULL, 'm'},
		{"pid", required_argument, NULL, 'P'},
		{"fd", required_argument, NULL, 'f'},
		{"comm", required_argument, NULL, 'c'},
		{"l7-proto", required_argument, NULL, 'l'},
		{"file-name", required_argument, NULL, 'n'},
		{"start-line", required_argument, NULL, 's'},
		{"end-line", required_argument, NULL, 'e'},
		{"ipaddr", required_argument, NULL, 'i'},
		{"port", required_argument, NULL, 'p'},
		{"older-than", required_argument, NULL, OPT_OLDER_THAN},
		{"top", required_argument, NULL, OPT_TOP},
		{NULL, 0, NULL, 0},
	};

	memset(conf, 0, sizeof(*conf));
	conf->af = AF_UNSPEC;
	conf->only_stdout = false;
	conf->timeout = TIMEOUT_DEF;
	conf->older_than = PROC_CACHE_RECLAIM_OLDER_THAN_DEF;
	conf->pid = 0;
	conf->l7_proto = 0;
	conf->match_str = match_str_def;
	conf->comm_str = comm_str_def;
	conf->is_all_files = false;

	if (argc <= 1) {
		usage();
		exit(0);
	}

	while ((opt =
		getopt_long(argc, argv, "vhVCOAt:m:P:f:c:l:n:f:e:i:p:", opts,
			    NULL)) != -1) {
		switch (opt) {
		case 'v':
			conf->verbose = 1;
			break;
		case 'h':
			usage();
			exit(0);
		case 'V':
			printf(DF_BPF_NAME "-" DF_BPF_VERSION "\n");
			exit(0);
		case 'C':
			conf->color = true;
			break;
		case 'O':
			conf->only_stdout = true;
			break;
		case 'A':
			conf->is_all_files = true;
			break;
		case 't':
			conf->timeout_arg = optarg;
			break;
		case 'P':
			conf->pid = atoi(optarg);
			if (conf->pid < 0) {
				fprintf(stderr,
					"Invalid option: --pid, need >= 0\n");
				return -1;
			}
			break;
		case 'f':
			conf->fd = atoi(optarg);
			if (conf->pid < 0) {
				fprintf(stderr,
					"Invalid option: --fd, need >= 0\n");
				return -1;
			}
			break;
		case 'l':
			conf->l7_proto = atoi(optarg);
			if (conf->l7_proto < 0) {
				fprintf(stderr,
					"Invalid option: --l7-proto, need >= 0\n");
				return -1;
			}
			break;
		case OPT_OLDER_THAN:
			{
				char *end = NULL;
				unsigned long value;
				errno = 0;
				value = strtoul(optarg, &end, 10);
				if (errno != 0 || end == optarg || *end != '\0' ||
				    value > UINT32_MAX) {
					fprintf(stderr,
						"Invalid option: --older-than\n");
					return -1;
				}
				conf->older_than = (u32)value;
			}
			break;
		case OPT_TOP:
			if (optarg[0] < '0' || optarg[0] > '9' ||
			    parse_uint_arg(optarg, &conf->top) || !conf->top) {
				fprintf(stderr, "Invalid --top value. Expected a positive integer.\n");
				return -1;
			}
			break;
		case 'c':{
				if (optarg == NULL) {
					fprintf(stderr,
						"Invalid option: --comm\n");
					return -1;
				}
				int len = strlen(optarg) + 1;
				conf->comm_str = malloc(len);
				if (conf->comm_str == NULL) {
					fprintf(stderr, "malloc failed\n");
					return -1;
				}
				memcpy((void *)conf->comm_str, (void *)optarg,
				       len);
				conf->comm_str[len] = '\0';
			}
			break;
		case 'm':
			{
				if (optarg == NULL) {
					fprintf(stderr,
						"Invalid option: --match-str");
					return -1;
				}

				int len = strlen(optarg) + 1;
				conf->match_str = malloc(len);
				if (conf->match_str == NULL) {
					fprintf(stderr, "malloc failed\n");
					return -1;
				}
				memcpy((void *)conf->match_str, (void *)optarg,
				       len);
				conf->match_str[len] = '\0';
			}
			break;
		case 'n':
			{
				if (optarg == NULL) {
					fprintf(stderr,
						"Invalid option: --file-name\n");
					return -1;
				}

				int len = strlen(optarg) + 1;
				conf->file_name = malloc(len);
				if (conf->file_name == NULL) {
					fprintf(stderr, "malloc failed\n");
					return -1;
				}
				memcpy((void *)conf->file_name, (void *)optarg,
				       len);
				conf->file_name[len] = '\0';
			}
			break;
		case 'i':
			{
				if (optarg == NULL) {
					fprintf(stderr,
						"Invalid option: --ipaddr\n");
					return -1;
				}

				int len = strlen(optarg) + 1;
				conf->ip = malloc(len);
				if (conf->ip == NULL) {
					fprintf(stderr, "malloc failed\n");
					return -1;
				}
				memcpy((void *)conf->ip, (void *)optarg, len);
				conf->ip[len] = '\0';
			}
			break;
		case 's':
			if (parse_uint_arg(optarg, &conf->start_line) < 0) {
				fprintf(stderr,
					"Invalid option: --start-line\n");
				return -1;
			}
			break;

		case 'e':
			if (parse_uint_arg(optarg, &conf->end_line) < 0) {
				fprintf(stderr, "Invalid option: --end-line\n");
				return -1;
			}
			break;
		case 'p':
			if (parse_uint_arg(optarg, &conf->port) < 0) {
				fprintf(stderr, "Invalid option: --port\n");
				return -1;
			}
			conf->port_set = true;
			break;
		case '?':
		default:
			fprintf(stderr, "Invalid option: %s\n", argv[optind]);
			return -1;
		}
	}

	/* at least two args for: obj and cmd */
	if (optind >= argc) {
		usage();
		exit(1);
	}

	argc -= optind;
	argv += optind;

	conf->obj = argv[0];
	if (conf->top && strcmp(conf->obj, "memleak")) {
		fprintf(stderr, "--top is only supported by memleak show.\n");
		return -1;
	}
	if (conf->timeout_arg && strcmp(conf->obj, "memleak")) {
		conf->timeout = atoi(conf->timeout_arg);
		if (conf->timeout <= 0) {
			fprintf(stderr, "Invalid option: --timeout\n");
			return -1;
		}
	}
	if (argc < 2) {
		obj = df_bpf_obj_get(conf->obj);
		if (obj && obj->help)
			obj->help();
		else
			usage();
		exit(1);
	}

	if (strcmp(argv[1], "show") == 0 || strcmp(argv[1], "list") == 0
	    || strcmp(argv[1], "get") == 0) {
		conf->cmd = DF_BPF_CMD_SHOW;
		goto show_exit;
	} else if (strcmp(argv[1], "set") == 0) {
		conf->cmd = DF_BPF_CMD_SET;
		goto show_exit;
	} else if (strcmp(argv[1], "on") == 0) {
		conf->cmd = DF_BPF_CMD_ON;
		goto show_exit;
	} else if (strcmp(argv[1], "off") == 0) {
		conf->cmd = DF_BPF_CMD_OFF;
		goto show_exit;
	} else if (strcmp(argv[1], "print") == 0) {
		conf->cmd = DF_BPF_CMD_PRINT;
		goto show_exit;
	} else if (strcmp(argv[1], "ls") == 0) {
		conf->cmd = DF_BPF_CMD_SHOW;
		goto show_exit;
	} else if (strcmp(argv[1], "clear") == 0) {
		conf->cmd = DF_BPF_CMD_FLUSH;
		goto show_exit;
	} else if (strcmp(argv[1], "find") == 0) {
		conf->cmd = DF_BPF_CMD_FIND;
		goto show_exit;
	} else if (strcmp(argv[1], "help") == 0) {
		conf->cmd = DF_BPF_CMD_HELP;
		goto show_exit;
	}
#if 0
	if (argc < 3) {
		usage();
		exit(1);
	}

	if (strcmp(argv[1], "set") == 0 && strcmp(argv[2], "delay"))
		conf->cmd = DF_BPF_CMD_SETDELAY;
	else {
		usage();
		exit(1);
	}

	conf->argc = argc - 3;
	conf->argv = argv + 3;
	return 0;
#endif
show_exit:
	conf->argc = argc - 2;
	conf->argv = argv + 2;
	return 0;
}

int main(int argc, char *argv[])
{
	char *prog;
	struct df_bpf_conf conf = { 0 };
	struct df_bpf_obj *obj;
	int err;

	if ((prog = strchr(argv[0], '/')) != NULL)
		*prog++ = '\0';
	else
		prog = argv[0];

	if (parse_args(argc, argv, &conf) != 0)
		exit(1);

	if ((obj = df_bpf_obj_get(conf.obj)) == NULL) {
		fprintf(stderr, "%s: invalid object, use `-h' for help.\n",
			prog);
		exit(1);
	}

	if (conf.cmd == DF_BPF_CMD_HELP) {
		if (obj->help) {
			obj->help();
			return ETR_OK;
		}
	}

	if ((err = obj->do_cmd(obj, conf.cmd, &conf)) != ETR_OK) {
		fprintf(stderr, "%s: %s\n", prog, trace_strerror(err));
		exit(1);
	}

	exit(0);
}
