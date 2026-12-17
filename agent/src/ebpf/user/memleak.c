/* SPDX-License-Identifier: Apache-2.0 */
#define _GNU_SOURCE
#include <malloc.h>
#include <sys/mman.h>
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
	uint64_t start_time;
	struct memleak_config config;
	struct memleak_report report;
};

/* The timer and control socket can access the same session. */
static pthread_mutex_t session_lock = PTHREAD_MUTEX_INITIALIZER;
static struct memleak_session *session;

/* Field 22 in proc stat is the start time in clock ticks. The name can contain spaces. */
static uint64_t process_start(pid_t pid, char *comm)
{
	char path[64], stat[4096];
	snprintf(path, sizeof(path), "/proc/%d/stat", pid);
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 0;
	ssize_t length = read(fd, stat, sizeof(stat) - 1);
	close(fd);
	if (length <= 0)
		return 0;
	stat[length] = '\0';

	char *begin = strchr(stat, '('), *end = strrchr(stat, ')');
	if (!begin || !end || end <= begin || end[1] != ' ' ||
	    end[2] == 'Z' || end[2] == 'X')
		return 0;

	if (comm)
		snprintf(comm, MEMLEAK_COMM_LEN, "%.*s", (int)(end - begin - 1), begin + 1);
	const char *field = end + 2;
	for (int i = 3; i < 22; i++) {
		field = strchr(field, ' ');
		if (!field)
			return 0;
		field++;
	}
	return strtoull(field, NULL, 10);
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

static int map_id(int fd, uint32_t *id)
{
	struct bpf_map_info info = {};
	union bpf_attr attr = {};
	attr.info.bpf_fd = fd;
	attr.info.info_len = sizeof(info);
	attr.info.info = (uintptr_t)&info;
	if (syscall(SYS_bpf, BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) < 0)
		return ETR_SYSCALL;
	*id = info.id;
	return ETR_OK;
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

static void expire_session(void)
{
	if (session && session->obj && session->config.deadline_ns &&
	    gettime(CLOCK_MONOTONIC, TIME_TYPE_NAN) >= session->config.deadline_ns) {
		stop_probes(session);
		session->report.state = MEMLEAK_TIMED_OUT;
	}
}

static int memleak_tick(void)
{
	if (pthread_mutex_trylock(&session_lock))
		return ETR_OK;
	expire_session();
	pthread_mutex_unlock(&session_lock);
	return ETR_OK;
}

static int start_session(pid_t pid, uint64_t timeout_ns)
{
	if (!pid)
		pid = getpid();
	char comm[MEMLEAK_COMM_LEN] = "";
	uint64_t start_time = process_start(pid, comm);
	if (!start_time)
		return ETR_PROC_FAIL;
	if (session && session->obj) {
		if (session->pid == pid && session->start_time == start_time)
			return set_timeout(session, timeout_ns);
		if (process_start(session->pid, NULL) == session->start_time)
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
	s->start_time = start_time;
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
	if (!stacks || stacks->def.value_size != sizeof(struct memleak_stack))
		goto out;
	s->report.stack_value_size = stacks->def.value_size;
	s->alloc_fd = dup_map(s->obj, "__memleak_allocs");
	s->stack_fd = dup_map(s->obj, "__memleak_stacks");
	s->loss_fd = dup_map(s->obj, "__memleak_losses");
	if (config_fd < 0 || s->alloc_fd < 0 || s->stack_fd < 0 || s->loss_fd < 0 ||
	    map_id(s->alloc_fd, &s->report.alloc_map_id) ||
	    map_id(s->stack_fd, &s->report.stack_map_id))
		goto out;

	ret = attach_hooks(s, locations);
	if (ret)
		goto out;
	if (process_start(pid, NULL) != start_time) {
		ret = ETR_PROC_FAIL;
		goto out;
	}

	s->config = (struct memleak_config){
		.enabled = 1,
		.realloc_zero_frees = glibc_path(locations[2].path),
	};
	ret = set_timeout(s, timeout_ns);
	if (ret)
		goto out;

	s->report.state = MEMLEAK_RUNNING;
	free_session(session);
	session = s;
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
	else if (session)
		stop_probes(session);
	pthread_mutex_unlock(&session_lock);
	return ret;
}

static int memleak_get(sockoptid_t id, const void *in, size_t size, void **out, size_t *out_size)
{
	if (id != SOCKOPT_GET_MEMLEAK || size)
		return ETR_INVAL;
	struct memleak_report *report = calloc(1, sizeof(*report));
	if (!report)
		return ETR_NOMEM;

	pthread_mutex_lock(&session_lock);
	expire_session();
	if (session && session->obj && process_start(session->pid, NULL) != session->start_time)
		stop_probes(session);

	if (session) {
		*report = session->report;
		uint32_t key = 0;
		if (bpf_lookup_elem(session->loss_fd, &key, &report->losses)) {
			pthread_mutex_unlock(&session_lock);
			free(report);
			return ETR_IO;
		}
	}
	pthread_mutex_unlock(&session_lock);
	report->realtime_offset_ns = gettime(CLOCK_REALTIME, TIME_TYPE_NAN) -
				     gettime(CLOCK_MONOTONIC, TIME_TYPE_NAN);
	*out = report;
	*out_size = sizeof(*report);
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
	if (ret)
		sockopt_unregister(&opts);
	return ret;
}
