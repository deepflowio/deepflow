/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include <malloc.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <bcc/libbpf.h>
#include "tracer.h"
#include "probe.h"
#include "kernel_maccess.h"
#include "../memleak.h"
#include "memleak_bpf.c"

struct memleak_hook {
	const char *name;
	uintptr_t self_address;
};

static const struct memleak_hook hooks[] = {
	{"malloc", (uintptr_t)malloc},
	{"calloc", (uintptr_t)calloc},
	{"realloc", (uintptr_t)realloc},
	{"free", (uintptr_t)free},
	{"mmap", (uintptr_t)mmap},
	{"munmap", (uintptr_t)munmap},
	{"posix_memalign", (uintptr_t)posix_memalign},
	{"aligned_alloc", (uintptr_t)aligned_alloc},
	{"memalign", (uintptr_t)memalign},
	{"valloc", (uintptr_t)valloc},
#ifdef __GLIBC__
	{"pvalloc", (uintptr_t)pvalloc},
#else
	{"pvalloc", 0},
#endif
};

#define HOOK_COUNT (sizeof(hooks) / sizeof(hooks[0]))
#define REQUIRED_HOOKS 4

struct memleak_location {
	uint64_t offset;
	char path[PATH_MAX];
};

struct memleak_session {
	struct ebpf_object *obj;
	struct ebpf_link *exit_link;
	struct ebpf_link *links[HOOK_COUNT][2];
	char events[HOOK_COUNT][2][64];
	int alloc_fd;
	int stack_fd;
	int loss_fd;
	pid_t pid;
	struct memleak_config config;
	struct memleak_report report;
	bool final_report_pending;
};

/* The timer and control socket can access the same session. */
static pthread_mutex_t session_lock = PTHREAD_MUTEX_INITIALIZER;
static struct memleak_session *session;
static uint64_t session_epoch;

struct memleak_report_job {
	struct memleak_report report;
	uint64_t epoch;
	unsigned int top;
	int alloc_fd;
	int stack_fd;
	int error;
	bool pending;
	bool busy;
};

static struct memleak_report_job report_job;
static pthread_cond_t report_cond = PTHREAD_COND_INITIALIZER;
static uint32_t report_tid;

static void try_queue_final_report(void);

static bool report_matches(const struct memleak_report_job *job)
{
	return session && job->epoch == session_epoch &&
	       job->report.state == session->report.state;
}

static int write_report_file(const struct memleak_report_job *job)
{
	int fd = open(MEMLEAK_TMP_PATH, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
	if (fd < 0)
		return ETR_IO;
	FILE *output = fdopen(fd, "w");
	if (!output) {
		close(fd);
		unlink(MEMLEAK_TMP_PATH);
		return ETR_IO;
	}
	int ret = memleak_write_report(output, &job->report, job->top,
				       job->alloc_fd, job->stack_fd);
	if (fclose(output) && !ret)
		ret = ETR_IO;
	if (ret)
		unlink(MEMLEAK_TMP_PATH);
	return ret;
}

static void *memleak_report_worker(void *unused)
{
	pthread_setname_np(pthread_self(), "memleak-report");
	pthread_mutex_lock(&session_lock);
	report_tid = syscall(SYS_gettid);
	pthread_cond_broadcast(&report_cond);
	for (;;) {
		while (!report_job.pending)
			pthread_cond_wait(&report_cond, &session_lock);
		struct memleak_report_job job = report_job;
		report_job.pending = false;
		pthread_mutex_unlock(&session_lock);

		int ret = write_report_file(&job);
		close(job.alloc_fd);
		close(job.stack_fd);

		pthread_mutex_lock(&session_lock);
		if (!ret) {
			if (!report_matches(&job)) {
				unlink(MEMLEAK_TMP_PATH);
			} else if (rename(MEMLEAK_TMP_PATH, MEMLEAK_READY_PATH)) {
				unlink(MEMLEAK_TMP_PATH);
				ret = ETR_IO;
			}
		}
		if (ret)
			ebpf_warning("Generate memleak report failed: %s\n", trace_strerror(ret));
		report_job.error = ret;
		report_job.busy = false;
		try_queue_final_report();
	}
	return NULL;
}

static bool glibc_path(const char *path)
{
	const char *name = strrchr(path, '/');
	return name && (!strcmp(name + 1, "libc.so.6") || !strncmp(name + 1, "libc-2.", 7));
}

static bool have_allocator(const struct memleak_location *locations)
{
	for (unsigned int i = 0; i < REQUIRED_HOOKS; i++)
		if (!locations[i].path[0])
			return false;
	return true;
}

static void resolve_self(FILE *maps, struct memleak_location *locations)
{
	char line[PATH_MAX + 160];
	while (fgets(line, sizeof(line), maps)) {
		unsigned long begin, end, offset;
		int path_pos = 0;
		if (sscanf(line, "%lx-%lx %*s %lx %*s %*s %n",
			   &begin, &end, &offset, &path_pos) != 3 ||
		    line[path_pos] != '/')
			continue;

		line[strcspn(line, "\n")] = '\0';
		for (unsigned int i = 0; i < HOOK_COUNT; i++) {
			uintptr_t address = hooks[i].self_address;
			if (address >= begin && address < end &&
			    strlen(line + path_pos) < sizeof(locations[i].path)) {
				strcpy(locations[i].path, line + path_pos);
				locations[i].offset = offset + address - begin;
			}
		}
	}
}

static void resolve_elf(const char *path, struct memleak_location *locations)
{
	Elf *elf;
	int fd;
	if (openelf(path, &elf, &fd) != ETR_OK)
		return;

	size_t segments;
	if (gelf_getclass(elf) != ELFCLASS64 || elf_getphdrnum(elf, &segments))
		goto out;

	Elf_Scn *section = NULL;
	while ((section = elf_nextscn(elf, section))) {
		GElf_Shdr hdr;
		if (!gelf_getshdr(section, &hdr) || !hdr.sh_entsize ||
		    (hdr.sh_type != SHT_DYNSYM && hdr.sh_type != SHT_SYMTAB))
			continue;
		Elf_Data *data = elf_getdata(section, NULL);
		if (!data)
			continue;

		for (size_t j = 0; j < data->d_size / hdr.sh_entsize; j++) {
			GElf_Sym sym;
			if (!gelf_getsym(data, j, &sym) || sym.st_shndx == SHN_UNDEF ||
			    GELF_ST_TYPE(sym.st_info) != STT_FUNC)
				continue;

			const char *name = elf_strptr(elf, hdr.sh_link, sym.st_name);
			if (!name)
				continue;
			for (unsigned int i = 0; i < HOOK_COUNT; i++) {
				if (locations[i].path[0] || strcmp(name, hooks[i].name))
					continue;
				for (size_t p = 0; p < segments; p++) {
					GElf_Phdr ph;
					if (gelf_getphdr(elf, p, &ph) && ph.p_type == PT_LOAD &&
					    (ph.p_flags & PF_X) && sym.st_value >= ph.p_vaddr &&
					    sym.st_value - ph.p_vaddr < ph.p_filesz) {
						strcpy(locations[i].path, path);
						locations[i].offset = ph.p_offset + sym.st_value - ph.p_vaddr;
						break;
					}
				}
			}
		}
	}

out:
	elf_end(elf);
	close(fd);
}

static void resolve_process(pid_t pid, FILE *maps, struct memleak_location *locations)
{
	char path[PATH_MAX], line[PATH_MAX + 160], libc[PATH_MAX] = "";
	snprintf(path, sizeof(path), "/proc/%d/exe", pid);
	resolve_elf(path, locations);
	if (!have_allocator(locations))
		memset(locations, 0, HOOK_COUNT * sizeof(*locations));

	while (fgets(line, sizeof(line), maps)) {
		char perm[5];
		int pos = 0;
		if (sscanf(line, "%*s %4s %*s %*s %*s %n", perm, &pos) != 1 ||
		    perm[2] != 'x' || line[pos] != '/')
			continue;
		line[strcspn(line, "\n")] = '\0';
		const char *name = strrchr(line + pos, '/') + 1;
		int len = snprintf(path, sizeof(path), "/proc/%d/root%s", pid, line + pos);
		if (len >= (int)sizeof(path))
			continue;

		if (glibc_path(path) || !strncmp(name, "ld-musl-", 8) ||
		    !strncmp(name, "libc.musl-", 10) || !strcmp(name, "libc.so")) {
			strcpy(libc, path);
		} else if (!have_allocator(locations) &&
			   (!strncmp(name, "libjemalloc", 11) ||
			    !strncmp(name, "libtcmalloc", 11) ||
			    !strncmp(name, "libmimalloc", 11))) {
			resolve_elf(path, locations);
			if (!have_allocator(locations))
				memset(locations, 0, HOOK_COUNT * sizeof(*locations));
		}
	}
	if (libc[0]) {
		if (!have_allocator(locations)) {
			resolve_elf(libc, locations);
		} else {
			/* Keep malloc/free paired with their allocator; libc provides mappings. */
			struct memleak_location *mappings = calloc(HOOK_COUNT, sizeof(*mappings));
			if (mappings) {
				resolve_elf(libc, mappings);
				for (unsigned int i = REQUIRED_HOOKS; i < REQUIRED_HOOKS + 2; i++)
					if (!locations[i].path[0])
						locations[i] = mappings[i];
				free(mappings);
			}
		}
	}
}

static int map_fd(struct ebpf_object *obj, const char *name)
{
	struct ebpf_map *map = ebpf_obj__get_map_by_name(obj, name);
	return map ? map->fd : -1;
}

static void stop_probes(struct memleak_session *s)
{
	if (!s->obj)
		return;
	uint32_t key = 0;
	struct memleak_config disabled = {};
	int config = map_fd(s->obj, "__memleak_config");
	if (config >= 0)
		bpf_update_elem(config, &key, &disabled, BPF_ANY);

	for (unsigned int i = 0; i < HOOK_COUNT; i++)
		for (unsigned int ret = 0; ret < 2; ret++)
			if (s->links[i][ret])
				program__detach_probe(s->links[i][ret], ret,
						      s->events[i][ret], "uprobe");
	if (s->exit_link) {
		s->exit_link->detach(s->exit_link);
		free(s->exit_link);
	}
	release_object(s->obj);
	s->obj = NULL;
	s->report.state = MEMLEAK_OFF;
}

static void free_session(struct memleak_session *s)
{
	if (!s)
		return;
	stop_probes(s);
	if (s->alloc_fd >= 0)
		close(s->alloc_fd);
	if (s->stack_fd >= 0)
		close(s->stack_fd);
	if (s->loss_fd >= 0)
		close(s->loss_fd);
	free(s);
}

static int attach_hooks(struct memleak_session *s, const struct memleak_location *locations)
{
	struct kernel_maccess_result check;
	if (!kernel_maccess_get_runtime_result(&check))
		kernel_maccess_check(&check);
	bool read_user_safe = kernel_maccess_allows_enhanced_unwind(&check);

	for (unsigned int i = 0; i < HOOK_COUNT; i++) {
		if (!locations[i].path[0] ||
		    (!read_user_safe && !strcmp(hooks[i].name, "posix_memalign")))
			continue;
		bool duplicate = false;
		for (unsigned int j = 0; j < i; j++)
			if (s->links[j][0] && locations[j].offset == locations[i].offset &&
			    !strcmp(locations[j].path, locations[i].path))
				duplicate = true;
		if (duplicate)
			continue;

		for (unsigned int ret = 0; ret < 2; ret++) {
			char prog[64];
			snprintf(prog, sizeof(prog), "df_%s_memleak_%s", ret ? "UR" : "U", hooks[i].name);
			snprintf(s->events[i][ret], sizeof(s->events[i][ret]), "%c_df_memleak_%d_%s",
				 ret ? 'r' : 'p', s->report.pid, hooks[i].name);
			struct ebpf_prog *p = ebpf_obj__get_prog_by_name(s->obj, prog);
			void *link = NULL;
			if (!p || program__attach_uprobe(p, ret, s->pid, locations[i].path,
							 locations[i].offset, s->events[i][ret], &link))
				return ETR_NOHANDLE;
			s->links[i][ret] = link;
		}
	}

	struct ebpf_prog *exit_prog = ebpf_obj__get_prog_by_name(s->obj, "df_T_process_exit");
	s->exit_link = program__attach_tracepoint(exit_prog);
	if (!s->exit_link)
		return ETR_NOHANDLE;
	return ETR_OK;
}

static int dup_map(struct ebpf_object *obj, const char *name)
{
	int fd = map_fd(obj, name);
	return fd >= 0 ? fcntl(fd, F_DUPFD_CLOEXEC, 0) : -1;
}

static int set_timeout(struct memleak_session *s, uint64_t timeout_ns)
{
	uint32_t key = 0;
	struct memleak_config config = s->config;
	config.deadline_ns = timeout_ns ? gettime(CLOCK_MONOTONIC, TIME_TYPE_NAN) +
					    timeout_ns : 0;
	if (bpf_update_elem(map_fd(s->obj, "__memleak_config"), &key, &config, BPF_ANY))
		return ETR_UPDATE_MAP_FAILD;
	s->config = config;
	return ETR_OK;
}

static void finish_session(enum memleak_state state)
{
	if (!session || !session->obj)
		return;
	stop_probes(session);
	session->report.state = state;
	session->final_report_pending = true;
	try_queue_final_report();
}

static void expire_session(void)
{
	if (session && session->obj && session->config.deadline_ns &&
	    gettime(CLOCK_MONOTONIC, TIME_TYPE_NAN) >= session->config.deadline_ns)
		finish_session(MEMLEAK_TIMED_OUT);
}

static int memleak_tick(void)
{
	if (pthread_mutex_trylock(&session_lock))
		return ETR_OK;
	expire_session();
	try_queue_final_report();
	pthread_mutex_unlock(&session_lock);
	return ETR_OK;
}

static int start_session(pid_t pid, uint64_t timeout_ns)
{
	if (!pid)
		pid = getpid();
	char comm[MEMLEAK_COMM_LEN] = "";
	uint64_t start_time = get_process_start_ticks(pid, comm, sizeof(comm));
	if (!start_time)
		return ETR_PROC_FAIL;
	if (session && session->obj) {
		if (session->pid == pid && session->report.start_time_ticks == start_time)
			return set_timeout(session, timeout_ns);
		if (get_process_start_ticks(session->pid, NULL, 0) ==
		    session->report.start_time_ticks)
			return ETR_BUSY;
		stop_probes(session);
	}

	struct memleak_session *s = calloc(1, sizeof(*s));
	struct memleak_location *locations = calloc(HOOK_COUNT, sizeof(*locations));
	int ret = ETR_NOMEM;
	if (!s)
		goto out;
	s->alloc_fd = s->stack_fd = s->loss_fd = -1;
	if (!locations)
		goto out;

	s->pid = pid;
	s->report.start_time_ticks = start_time;
	memcpy(s->report.comm, comm, sizeof(comm));
	s->report.pid = pid;
	char path[64];
	snprintf(path, sizeof(path), "/proc/%d/maps", pid);
	FILE *file = fopen(path, "re");
	if (!file) {
		ret = ETR_PROC_FAIL;
		goto out;
	}
	if (pid == getpid())
		resolve_self(file, locations);
	else
		resolve_process(pid, file, locations);
	fclose(file);
	if (!have_allocator(locations)) {
		ret = ETR_NOSYMBOL;
		goto out;
	}

	s->obj = ebpf_open_buffer(memleak_ebpf_data, sizeof(memleak_ebpf_data), "memleak");
	ret = ETR_LOAD;
	if (!s->obj)
		goto out;
	s->obj->skip_vmlinux_btf = true;
	s->obj->keep_map_sizes = true;
	if (ebpf_obj_load(s->obj))
		goto out;
	int config_fd = map_fd(s->obj, "__memleak_config");
	struct ebpf_map *stacks = ebpf_obj__get_map_by_name(s->obj, "__memleak_stacks");
	struct ebpf_map *allocs = ebpf_obj__get_map_by_name(s->obj, "__memleak_allocs");
	if (!stacks || stacks->def.value_size != sizeof(struct memleak_stack) ||
	    !allocs || allocs->def.value_size != sizeof(struct memleak_alloc))
		goto out;
	s->report.stack_value_size = stacks->def.value_size;
	s->report.alloc_value_size = allocs->def.value_size;
	s->alloc_fd = dup_map(s->obj, "__memleak_allocs");
	s->stack_fd = dup_map(s->obj, "__memleak_stacks");
	s->loss_fd = dup_map(s->obj, "__memleak_losses");
	if (config_fd < 0 || s->alloc_fd < 0 || s->stack_fd < 0 || s->loss_fd < 0)
		goto out;

	ret = attach_hooks(s, locations);
	if (ret)
		goto out;
	if (get_process_start_ticks(pid, NULL, 0) != start_time) {
		ret = ETR_PROC_FAIL;
		goto out;
	}

	s->config = (struct memleak_config){
		.enabled = 1,
		.realloc_zero_frees = glibc_path(locations[2].path),
		.report_tid = report_tid,
	};
	ret = set_timeout(s, timeout_ns);
	if (ret)
		goto out;

	s->report.state = MEMLEAK_RUNNING;
	s->report.realtime_offset_ns = gettime(CLOCK_REALTIME, TIME_TYPE_NAN) -
				       gettime(CLOCK_MONOTONIC, TIME_TYPE_NAN);
	free_session(session);
	session = s;
	session_epoch++;
	s = NULL;

out:
	free(locations);
	free_session(s);
	return ret;
}

static int memleak_set(sockoptid_t id, const void *data, size_t size)
{
	const struct memleak_control *cmd = data;
	if (id != SOCKOPT_SET_MEMLEAK || size != sizeof(*cmd) || cmd->pid > INT_MAX ||
	    cmd->enable > 1 || cmd->timeout_ns > INT64_MAX ||
	    (!cmd->enable && (cmd->pid || cmd->timeout_ns)))
		return ETR_INVAL;

	int ret = ETR_OK;
	pthread_mutex_lock(&session_lock);
	expire_session();
	if (cmd->enable)
		ret = start_session(cmd->pid, cmd->timeout_ns);
	else
		finish_session(MEMLEAK_OFF);
	pthread_mutex_unlock(&session_lock);
	return ret;
}

/* 拿到文件锁才允许丢弃过期报告，避免删除客户端正在读取的文件。 */
static int discard_ready_report(int fd)
{
	if (flock(fd, LOCK_EX | LOCK_NB))
		return errno == EWOULDBLOCK ? ETR_INPROGRESS : ETR_IO;
	if (unlink(MEMLEAK_READY_PATH) && errno != ENOENT)
		return ETR_IO;
	return ETR_OK;
}

static int queue_report(unsigned int top)
{
	struct memleak_report_job job = {
		.report = session->report,
		.epoch = session_epoch,
		.top = top,
		.alloc_fd = -1,
		.stack_fd = -1,
		.pending = true,
		.busy = true,
	};
	uint32_t key = 0;
	if (bpf_lookup_elem(session->loss_fd, &key, &job.report.losses))
		return ETR_IO;

	job.alloc_fd = fcntl(session->alloc_fd, F_DUPFD_CLOEXEC, 0);
	job.stack_fd = fcntl(session->stack_fd, F_DUPFD_CLOEXEC, 0);
	if (job.alloc_fd < 0 || job.stack_fd < 0) {
		if (job.alloc_fd >= 0)
			close(job.alloc_fd);
		if (job.stack_fd >= 0)
			close(job.stack_fd);
		return ETR_IO;
	}
	report_job = job;
	pthread_cond_signal(&report_cond);
	return ETR_OK;
}

static int prepare_report(unsigned int top, struct memleak_show_reply *reply)
{
	int ret = ETR_OK;
	reply->state = MEMLEAK_SHOW_GENERATING;
	if (report_job.busy)
		return ETR_OK;

	bool matches = report_matches(&report_job) &&
	    (!report_job.top || report_job.top == top);
	int fd = open(MEMLEAK_READY_PATH, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (fd >= 0) {
		struct stat st;
		if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid()) {
			ret = ETR_IO;
		} else if (st.st_nlink && matches) {
			reply->state = MEMLEAK_SHOW_READY;
			reply->device = st.st_dev;
			reply->inode = st.st_ino;
			session->final_report_pending = false;
		} else if (st.st_nlink) {
			ret = discard_ready_report(fd);
		}
		close(fd);
		if (ret == ETR_INPROGRESS)
			return ETR_OK;
		if (ret || reply->state == MEMLEAK_SHOW_READY)
			return ret;
	} else if (errno != ENOENT)
		return ETR_IO;
	if (matches && report_job.error) {
		ret = report_job.error;
		report_job.error = ETR_OK;
		return ret;
	}
	ret = queue_report(top);
	if (!ret)
		session->final_report_pending = false;
	return ret;
}

static void try_queue_final_report(void)
{
	if (!session || !session->final_report_pending || report_job.busy)
		return;
	/* 停止后生成完整报告，兼容后续任意 --top 参数。 */
	struct memleak_show_reply reply = {};
	int ret = prepare_report(0, &reply);
	if (ret) {
		session->final_report_pending = false;
		ebpf_warning("Queue final memleak report failed: %s\n", trace_strerror(ret));
	}
}

static int memleak_get(sockoptid_t id, const void *in, size_t size, void **out, size_t *out_size)
{
	if (id != SOCKOPT_GET_MEMLEAK || size != sizeof(uint32_t))
		return ETR_INVAL;
	unsigned int top = *(const uint32_t *)in;
	struct memleak_show_reply *reply = calloc(1, sizeof(*reply));
	if (!reply)
		return ETR_NOMEM;
	int ret = ETR_OK;

	pthread_mutex_lock(&session_lock);
	expire_session();
	if (session && session->obj &&
	    get_process_start_ticks(session->pid, NULL, 0) != session->report.start_time_ticks)
		finish_session(MEMLEAK_OFF);
	if (session)
		ret = prepare_report(session->final_report_pending ? 0 : top, reply);
	pthread_mutex_unlock(&session_lock);
	if (ret) {
		free(reply);
		return ret;
	}
	*out = reply;
	*out_size = sizeof(*reply);
	return ETR_OK;
}

int memleak_register_sockopts(void)
{
	static struct tracer_sockopts opts = {
		.version = SOCKOPT_VERSION,
		.set_opt_min = SOCKOPT_SET_MEMLEAK,
		.set_opt_max = SOCKOPT_SET_MEMLEAK,
		.set = memleak_set,
		.get_opt_min = SOCKOPT_GET_MEMLEAK,
		.get_opt_max = SOCKOPT_GET_MEMLEAK,
		.get = memleak_get,
	};
	int ret = sockopt_register(&opts);
	if (ret)
		return ret;
	ret = register_period_event_op("memleak timeout", memleak_tick, 1);
	if (ret) {
		sockopt_unregister(&opts);
		return ret;
	}
	/* Agent 启动时清理上一进程遗留的报告，后台线程在追踪前创建。 */
	unlink(MEMLEAK_TMP_PATH);
	unlink(MEMLEAK_READY_PATH);
	pthread_t worker;
	if (pthread_create(&worker, NULL, memleak_report_worker, NULL)) {
		sockopt_unregister(&opts);
		return ETR_NORESOURCE;
	}
	pthread_detach(worker);
	pthread_mutex_lock(&session_lock);
	while (!report_tid)
		pthread_cond_wait(&report_cond, &session_lock);
	pthread_mutex_unlock(&session_lock);
	return ETR_OK;
}
