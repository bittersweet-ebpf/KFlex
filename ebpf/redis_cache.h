/* SPDX-License-Identifier: MIT */
#ifndef REDIS_CACHE_H
#define REDIS_CACHE_H

#define REDIS_PORT              6379
#define REDIS_MAX_KEY           64
#define REDIS_MAX_VAL           256
#define REDIS_MAX_CMD           512
#define REDIS_CACHE_ENTRIES     65536
#define REDIS_PENDING_MAX       1

struct redis_cache_entry {
	unsigned int hash;
	unsigned int vlen;
	unsigned int klen;
	unsigned char valid;
	char key[REDIS_MAX_KEY];
	char val[REDIS_MAX_VAL];
};

struct redis_parse_verb {
	char b[8];
};

struct redis_pending {
	unsigned int n;
	unsigned int klen[REDIS_PENDING_MAX];
	char key[REDIS_PENDING_MAX][REDIS_MAX_KEY];
};

struct redis_conn_key {
	unsigned int remote_ip4;
	unsigned int remote_port;
	unsigned int local_port;
};

struct redis_stats {
	unsigned int get_recv_count;
	unsigned int set_recv_count;
	unsigned int get_resp_count;
	unsigned int hit_count;
	unsigned int miss_count;
	unsigned int update_count;
	unsigned int invalidation_count;
	unsigned int pass_count;
	unsigned int verdict_calls;
	unsigned int skb_len_sum;
	unsigned int skb_len_max;
	unsigned int single_cmd;
	unsigned int coalesced;
	unsigned int partial;
	unsigned int other;
	unsigned int len_le_32;
	unsigned int len_le_64;
	unsigned int len_le_256;
	unsigned int len_le_512;
	unsigned int len_gt_512;
};

#define FNV_OFFSET_BASIS_32 2166136261u
#define FNV_PRIME_32        16777619u

#endif
