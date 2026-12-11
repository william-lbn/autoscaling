/* 仅作为一次性 x86 单 vCPU 测试 Guest 的 init。测试遵循内核自身的 300 名额。 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static void finish(int passed, const char *message)
{
	printf("compact-v2-kernel-test %s %s\n", passed ? "PASS" : "FAIL", message);
	fflush(stdout);
	reboot(RB_POWER_OFF);
	for (;;) pause();
}

static int read_bound(const char *path)
{
	int value = -1;
	FILE *input = fopen(path, "r");
	if (!input || fscanf(input, "%d", &value) != 1 || value < 0)
		finish(0, path);
	fclose(input);
	return value;
}

static const char slots[] = "/proc/sys/kernel/neonvm_task_slots";
static const char denied[] = "/proc/sys/kernel/neonvm_task_denials";

static void child_status(pid_t pid)
{
	int status;
	pid_t actual = waitpid(pid, &status, 0);
	if (actual < 1 || (pid > 0 && actual != pid) || !WIFEXITED(status) || WEXITSTATUS(status))
		finish(0, "child exit");
}

int main(void)
{
	int p[2], children = 0, previous = 0, wraps = 0, number, baseline, before_denied;
	pid_t child;
	struct rlimit nproc;
	struct stat source;
	setvbuf(stdout, NULL, _IONBF, 0);
	if (getpid() != 1 || mount("proc", "/proc", "proc", 0, NULL))
		finish(0, "requires isolated VM init with procfs");
	number = read_bound("/proc/sys/kernel/pid_max");
	if (read_bound("/proc/sys/kernel/neonvm_pid_max_limit") != 4096 || number != 4096 ||
	    read_bound("/proc/sys/kernel/neonvm_task_limit") != 300 ||
	    stat("/proc/sys/kernel/neonvm_task_limit", &source) || (source.st_mode & 0222) ||
	    getrlimit(RLIMIT_NPROC, &nproc))
		finish(0, "independent hard sources");
	baseline = read_bound(slots);
	before_denied = read_bound(denied);
	printf("baseline=%d pid_max=%d task_limit=300 nproc_soft=%llu nproc_hard=%llu\n",
	       baseline, number, (unsigned long long)nproc.rlim_cur, (unsigned long long)nproc.rlim_max);
	if (baseline <= 0 || baseline >= 300 || pipe(p))
		finish(0, "initial occupancy");
	/* 阻塞的子进程只等待父进程关闭管道。固定次数达到硬界，从不重试创建。 */
	for (int attempt = 0; attempt < 301; attempt++) {
		child = fork();
		if (child == -1) {
			if (errno != EAGAIN || read_bound(denied) <= before_denied || read_bound(slots) != 300)
				finish(0, "limit rejection cause");
			break;
		}
		if (!child) {
			char unused;
			close(p[1]);
			if (read(p[0], &unused, 1) != 0) _exit(1);
			_exit(0);
		}
		children++;
	}
	if (!children || children >= 300)
		finish(0, "unexpected capacity");
	printf("boundary_spawned=%d occupied=%d original_denials=%d current_denials=%d\n",
	       children, read_bound(slots), before_denied, read_bound(denied));
	close(p[1]);
	close(p[0]);
	while (children--) child_status(-1);
	if (read_bound(slots) >= 300) finish(0, "released slots");
	/* 顺序创建和回收跨越至少两次编号轮回，正常情况下只多占一个任务名额。 */
	for (int iteration = 0; iteration < 2 * number + 32; iteration++) {
		child = fork();
		if (child < 0) finish(0, "positive allocation after release");
		if (!child) _exit(0);
		if (child >= number) finish(0, "numeric ceiling");
		if (child < previous) wraps++;
		previous = child;
		child_status(child);
	}
	if (wraps < 2) finish(0, "insufficient PID cycles");
	printf("iterations=%d wraps=%d final_slots=%d\n", 2 * number + 32, wraps, read_bound(slots));
	finish(1, "capacity, recovery and repeated PID cycles");
}
