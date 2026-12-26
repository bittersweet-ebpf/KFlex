// SPDX-License-Identifier: MIT
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/resource.h>
#include <sys/stat.h>

#include <linux/bpf.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "redis_cache.h"

static volatile sig_atomic_t stop;
static volatile sig_atomic_t dump_stats;
static int g_stats_fd = -1;

static void on_signal(int sig)
{
	if (sig == SIGUSR1) {
		dump_stats = 1;
		return;
	}
	stop = 1;
}

static int libbpf_print(enum libbpf_print_level level, const char *fmt, va_list args)
{
	if (level == LIBBPF_DEBUG)
		return 0;
	return vfprintf(stderr, fmt, args);
}

static void print_stats(int map_fd)
{
	int ncpu = libbpf_num_possible_cpus();
	struct redis_stats *vals;
	struct redis_stats agg;
	__u32 key = 0;
	int i;

	vals = calloc((size_t)ncpu, sizeof(*vals));
	if (!vals)
		return;
	memset(&agg, 0, sizeof(agg));
	if (bpf_map_lookup_elem(map_fd, &key, vals) == 0) {
		for (i = 0; i < ncpu; i++) {
			agg.get_recv_count += vals[i].get_recv_count;
			agg.set_recv_count += vals[i].set_recv_count;
			agg.get_resp_count += vals[i].get_resp_count;
			agg.hit_count += vals[i].hit_count;
			agg.miss_count += vals[i].miss_count;
			agg.update_count += vals[i].update_count;
			agg.invalidation_count += vals[i].invalidation_count;
			agg.pass_count += vals[i].pass_count;
			agg.verdict_calls += vals[i].verdict_calls;
			agg.skb_len_sum += vals[i].skb_len_sum;
			if (vals[i].skb_len_max > agg.skb_len_max)
				agg.skb_len_max = vals[i].skb_len_max;
			agg.single_cmd += vals[i].single_cmd;
			agg.coalesced += vals[i].coalesced;
			agg.partial += vals[i].partial;
			agg.other += vals[i].other;
			agg.len_le_32 += vals[i].len_le_32;
			agg.len_le_64 += vals[i].len_le_64;
			agg.len_le_256 += vals[i].len_le_256;
			agg.len_le_512 += vals[i].len_le_512;
			agg.len_gt_512 += vals[i].len_gt_512;
		}
	}
	printf("STAT get_recv_count %u\n", agg.get_recv_count);
	printf("STAT set_recv_count %u\n", agg.set_recv_count);
	printf("STAT get_resp_count %u\n", agg.get_resp_count);
	printf("STAT hit_count %u\n", agg.hit_count);
	printf("STAT miss_count %u\n", agg.miss_count);
	printf("STAT update_count %u\n", agg.update_count);
	printf("STAT invalidation_count %u\n", agg.invalidation_count);
	printf("STAT pass_count %u\n", agg.pass_count);
	printf("STAT verdict_calls %u\n", agg.verdict_calls);
	printf("STAT skb_len_sum %u\n", agg.skb_len_sum);
	printf("STAT skb_len_max %u\n", agg.skb_len_max);
	printf("STAT single_cmd %u\n", agg.single_cmd);
	printf("STAT coalesced %u\n", agg.coalesced);
	printf("STAT partial %u\n", agg.partial);
	printf("STAT other %u\n", agg.other);
	printf("STAT len_le_32 %u\n", agg.len_le_32);
	printf("STAT len_le_64 %u\n", agg.len_le_64);
	printf("STAT len_le_256 %u\n", agg.len_le_256);
	printf("STAT len_le_512 %u\n", agg.len_le_512);
	printf("STAT len_gt_512 %u\n", agg.len_gt_512);
	fflush(stdout);
	free(vals);
}

int main(int argc, char **argv)
{
	const char *obj_path = "ebpf/redis_kern.o";
	const char *cgroup_path = "/sys/fs/cgroup";
	struct rlimit r = { RLIM_INFINITY, RLIM_INFINITY };
	struct bpf_object *obj = NULL;
	struct bpf_program *prog;
	int cgroup_fd = -1;
	int sockhash_fd, stats_fd;
	int sockops_fd, verdict_fd, msg_fd;
	int err;

	if (argc > 1)
		obj_path = argv[1];
	if (argc > 2)
		cgroup_path = argv[2];

	if (setrlimit(RLIMIT_MEMLOCK, &r)) {
		perror("setrlimit");
		return 1;
	}
	libbpf_set_print(libbpf_print);

	obj = bpf_object__open_file(obj_path, NULL);
	if (libbpf_get_error(obj)) {
		fprintf(stderr, "open %s failed\n", obj_path);
		return 1;
	}
	prog = bpf_object__find_program_by_name(obj, "redis_sockops");
	if (!prog) {
		fprintf(stderr, "missing redis_sockops\n");
		return 1;
	}
	bpf_program__set_type(prog, BPF_PROG_TYPE_SOCK_OPS);
	bpf_program__set_expected_attach_type(prog, BPF_CGROUP_SOCK_OPS);

	prog = bpf_object__find_program_by_name(obj, "redis_verdict");
	if (!prog) {
		fprintf(stderr, "missing redis_verdict\n");
		return 1;
	}
	bpf_program__set_type(prog, BPF_PROG_TYPE_SK_SKB);
	bpf_program__set_expected_attach_type(prog, BPF_SK_SKB_VERDICT);

	prog = bpf_object__find_program_by_name(obj, "redis_sk_msg");
	if (!prog) {
		fprintf(stderr, "missing redis_sk_msg\n");
		return 1;
	}
	bpf_program__set_type(prog, BPF_PROG_TYPE_SK_MSG);
	bpf_program__set_expected_attach_type(prog, BPF_SK_MSG_VERDICT);

	if (bpf_object__load(obj)) {
		fprintf(stderr, "load %s failed\n", obj_path);
		return 1;
	}

	sockhash_fd = bpf_object__find_map_fd_by_name(obj, "sockhash");
	stats_fd = bpf_object__find_map_fd_by_name(obj, "stats_map");
	g_stats_fd = stats_fd;
	prog = bpf_object__find_program_by_name(obj, "redis_sockops");
	sockops_fd = prog ? bpf_program__fd(prog) : -1;
	prog = bpf_object__find_program_by_name(obj, "redis_verdict");
	verdict_fd = prog ? bpf_program__fd(prog) : -1;
	prog = bpf_object__find_program_by_name(obj, "redis_sk_msg");
	msg_fd = prog ? bpf_program__fd(prog) : -1;
	if (sockhash_fd < 0 || stats_fd < 0 || sockops_fd < 0 ||
	    verdict_fd < 0 || msg_fd < 0) {
		fprintf(stderr, "missing maps or programs\n");
		return 1;
	}

	cgroup_fd = open(cgroup_path, O_RDONLY);
	if (cgroup_fd < 0) {
		perror("open cgroup");
		return 1;
	}

	err = bpf_prog_attach(sockops_fd, cgroup_fd, BPF_CGROUP_SOCK_OPS, 0);
	if (err) {
		fprintf(stderr, "attach sockops: %s\n", strerror(-err));
		return 1;
	}
	err = bpf_prog_attach(verdict_fd, sockhash_fd, BPF_SK_SKB_VERDICT, 0);
	if (err) {
		fprintf(stderr, "attach verdict: %s\n", strerror(-err));
		return 1;
	}
	err = bpf_prog_attach(msg_fd, sockhash_fd, BPF_SK_MSG_VERDICT, 0);
	if (err) {
		fprintf(stderr, "attach sk_msg: %s\n", strerror(-err));
		return 1;
	}

	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	signal(SIGUSR1, on_signal);
	printf("Redis TCP GET cache is ON (port=%d)\n", REDIS_PORT);
	fflush(stdout);

	while (!stop) {
		pause();
		if (dump_stats) {
			dump_stats = 0;
			print_stats(g_stats_fd);
		}
	}

	print_stats(stats_fd);
	bpf_prog_detach2(msg_fd, sockhash_fd, BPF_SK_MSG_VERDICT);
	bpf_prog_detach2(verdict_fd, sockhash_fd, BPF_SK_SKB_VERDICT);
	bpf_prog_detach2(sockops_fd, cgroup_fd, BPF_CGROUP_SOCK_OPS);
	close(cgroup_fd);
	bpf_object__close(obj);
	return 0;
}
