// SPDX-License-Identifier: MIT
/*
 * BMC-style Redis TCP look-aside cache.
 *
 * After the Linux TCP stack reassembles the stream, GET hits are answered
 * from an in-kernel cache. SET, misses, and every other command stay on
 * the userspace Redis path. Cache fill observes Redis GET replies; SET
 * invalidates the matching key.
 *
 * SK_SKB verdict is used without stream parser so a grown reply is sent
 * with skb->len. Only a single complete command in the skb is offloaded.
 */
#include <linux/bpf.h>
#include <linux/in.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "redis_cache.h"

char LICENSE[] SEC("license") = "Dual MIT/GPL";

struct {
	__uint(type, BPF_MAP_TYPE_SOCKHASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, __u64);
} sockhash SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, REDIS_CACHE_ENTRIES);
	__type(key, __u32);
	__type(value, struct redis_cache_entry);
} cache_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct redis_conn_key);
	__type(value, struct redis_pending);
} pending_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct redis_stats);
} stats_map SEC(".maps");

struct parse_cmd {
	int is_get;
	int is_set;
	int klen;
	int vlen;
	int cmd_len;
	char key[REDIS_MAX_KEY];
	char verb[8];
};

struct scratch {
	char buf[REDIS_MAX_CMD];
	char reply[REDIS_MAX_VAL + 16];
	struct parse_cmd cmd;
	struct redis_cache_entry ent;
	struct redis_pending pending;
	char key[REDIS_MAX_KEY];
	char verb[8];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct scratch);
} scratch_map SEC(".maps");

static __always_inline struct scratch *get_scratch(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&scratch_map, &zero);
}

static __always_inline struct redis_stats *get_stats(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&stats_map, &zero);
}

static __always_inline void copy_key(char *dst, const char *src)
{
	int i;

#pragma unroll
	for (i = 0; i < REDIS_MAX_KEY; i++)
		dst[i] = src[i];
}

static __always_inline void zero_key(char *dst)
{
	int i;

#pragma unroll
	for (i = 0; i < REDIS_MAX_KEY; i++)
		dst[i] = 0;
}

static __always_inline void zero_verb(char *dst)
{
	int i;

#pragma unroll
	for (i = 0; i < 8; i++)
		dst[i] = 0;
}

static __always_inline void zero_val(char *dst)
{
	int i;

#pragma unroll
	for (i = 0; i < REDIS_MAX_VAL; i++)
		dst[i] = 0;
}

static __always_inline __u32 fnv1a(const char *key, int klen)
{
	__u32 hash = FNV_OFFSET_BASIS_32;
	int i;

#pragma unroll
	for (i = 0; i < REDIS_MAX_KEY; i++) {
		if (i >= klen)
			break;
		hash ^= (unsigned char)key[i];
		hash *= FNV_PRIME_32;
	}
	return hash;
}

static __always_inline int bound_pos(int pos, int len)
{
	if (pos < 0 || pos >= REDIS_MAX_CMD || pos >= len)
		return -1;
	return pos & (REDIS_MAX_CMD - 1);
}

static __always_inline int parse_uint(const char *buf, int len, int *pos, int *out)
{
	int v = 0;
	int n = 0;
	int i;
	int base = bound_pos(*pos, len);

	if (base < 0)
		return -1;
#pragma unroll
	for (i = 0; i < 8; i++) {
		int p = base + i;

		if (p >= len || p >= REDIS_MAX_CMD)
			return -1;
		p &= (REDIS_MAX_CMD - 1);
		if (buf[p] < '0' || buf[p] > '9')
			break;
		v = v * 10 + (buf[p] - '0');
		n++;
	}
	if (n == 0)
		return -1;
	*pos = base + n;
	*out = v;
	return 0;
}

static __always_inline int skip_crlf(const char *buf, int len, int *pos)
{
	int p = bound_pos(*pos, len);

	if (p < 0 || p + 1 >= len || p > REDIS_MAX_CMD - 2)
		return -1;
	p &= (REDIS_MAX_CMD - 1);
	if (buf[p] != '\r' || buf[(p + 1) & (REDIS_MAX_CMD - 1)] != '\n')
		return -1;
	*pos = p + 2;
	return 0;
}

static __always_inline int parse_bulk(const char *buf, int len, int *pos,
				     char *out, int out_max, int *out_len)
{
	int blen = 0;
	int i;
	int p = bound_pos(*pos, len);

	if (p < 0 || buf[p] != '$')
		return -1;
	*pos = p + 1;
	if (parse_uint(buf, len, pos, &blen) < 0)
		return -1;
	if (skip_crlf(buf, len, pos) < 0)
		return -1;
	p = bound_pos(*pos, len);
	if (p < 0 || blen <= 0 || blen > out_max || p + blen > len)
		return -1;
#pragma unroll
	for (i = 0; i < REDIS_MAX_KEY; i++) {
		int off = p + i;

		if (i >= blen)
			break;
		if (i >= out_max)
			return -1;
		if (off < 0 || off >= len || off >= REDIS_MAX_CMD)
			return -1;
		off &= (REDIS_MAX_CMD - 1);
		out[i] = buf[off];
	}
	*pos = p + blen;
	if (skip_crlf(buf, len, pos) < 0)
		return -1;
	*out_len = blen;
	return 0;
}

static __always_inline int parse_one_cmd(const char *buf, int len, struct parse_cmd *cmd)
{
	int pos = 0;
	int nargs = 0;
	int clen = 0;

	cmd->is_get = 0;
	cmd->is_set = 0;
	cmd->klen = 0;
	cmd->vlen = 0;
	cmd->cmd_len = 0;
	zero_key(cmd->key);
	zero_verb(cmd->verb);

	if (len < 8 || len > REDIS_MAX_CMD || buf[0] != '*')
		return -1;
	pos = 1;
	if (parse_uint(buf, len, &pos, &nargs) < 0)
		return -1;
	if (skip_crlf(buf, len, &pos) < 0)
		return -1;
	if (nargs < 2 || nargs > 3)
		return -1;
	if (parse_bulk(buf, len, &pos, cmd->verb, 8, &clen) < 0)
		return -1;
	if (parse_bulk(buf, len, &pos, cmd->key, REDIS_MAX_KEY, &cmd->klen) < 0)
		return -1;

	if (clen == 3 &&
	    (cmd->verb[0] == 'G' || cmd->verb[0] == 'g') &&
	    (cmd->verb[1] == 'E' || cmd->verb[1] == 'e') &&
	    (cmd->verb[2] == 'T' || cmd->verb[2] == 't') &&
	    nargs == 2) {
		cmd->is_get = 1;
		cmd->cmd_len = pos;
		return 0;
	}

	if (clen == 3 &&
	    (cmd->verb[0] == 'S' || cmd->verb[0] == 's') &&
	    (cmd->verb[1] == 'E' || cmd->verb[1] == 'e') &&
	    (cmd->verb[2] == 'T' || cmd->verb[2] == 't') &&
	    nargs == 3) {
		int p = bound_pos(pos, len);

		if (p < 0 || buf[p] != '$')
			return -1;
		pos = p + 1;
		if (parse_uint(buf, len, &pos, &cmd->vlen) < 0)
			return -1;
		if (skip_crlf(buf, len, &pos) < 0)
			return -1;
		p = bound_pos(pos, len);
		if (p < 0 || cmd->vlen < 0 || p + cmd->vlen > len)
			return -1;
		pos = p + cmd->vlen;
		if (skip_crlf(buf, len, &pos) < 0)
			return -1;
		cmd->is_set = 1;
		cmd->cmd_len = pos;
		return 0;
	}

	return -1;
}

static __always_inline int key_equal(const char *a, int alen, const char *b, int blen)
{
	int i;

	if (alen != blen)
		return 0;
#pragma unroll
	for (i = 0; i < REDIS_MAX_KEY; i++) {
		if (i >= alen)
			break;
		if (a[i] != b[i])
			return 0;
	}
	return 1;
}

static __always_inline void cache_invalidate(const char *key, int klen)
{
	__u32 hash = fnv1a(key, klen);
	struct redis_cache_entry *e = bpf_map_lookup_elem(&cache_map, &hash);
	struct redis_stats *st = get_stats();

	if (e && e->valid && e->hash == hash && key_equal(e->key, e->klen, key, klen)) {
		e->valid = 0;
		if (st)
			st->invalidation_count++;
	}
}

static __always_inline void pending_push(struct redis_conn_key *ck, const char *key,
					int klen, struct scratch *sc)
{
	struct redis_pending *p = bpf_map_lookup_elem(&pending_map, ck);
	int idx;
	int i;

	if (!p) {
		sc->pending.n = 0;
#pragma unroll
		for (i = 0; i < REDIS_PENDING_MAX; i++) {
			sc->pending.klen[i] = 0;
			zero_key(sc->pending.key[i]);
		}
		bpf_map_update_elem(&pending_map, ck, &sc->pending, BPF_NOEXIST);
		p = bpf_map_lookup_elem(&pending_map, ck);
		if (!p)
			return;
	}
	if (p->n >= REDIS_PENDING_MAX)
		return;
	idx = p->n;
	if (idx < 0 || idx >= REDIS_PENDING_MAX)
		return;
	p->klen[idx] = klen;
	copy_key(p->key[idx], key);
	p->n++;
}

static __always_inline int pending_pop(struct redis_conn_key *ck, char *key, int *klen)
{
	struct redis_pending *p = bpf_map_lookup_elem(&pending_map, ck);
	int i;

	if (!p || p->n == 0)
		return -1;
	*klen = p->klen[0];
	copy_key(key, p->key[0]);
#pragma unroll
	for (i = 0; i < REDIS_PENDING_MAX - 1; i++) {
		p->klen[i] = p->klen[i + 1];
		copy_key(p->key[i], p->key[i + 1]);
	}
	p->n--;
	return 0;
}

static __always_inline int uitoa(unsigned int v, char *out)
{
	char tmp[4];
	int n = 0;
	int i;

	if (v == 0) {
		out[0] = '0';
		return 1;
	}
	for (i = 0; i < 3; i++) {
		if (v == 0)
			break;
		tmp[n++] = '0' + (v % 10);
		v /= 10;
	}
	for (i = 0; i < 3; i++) {
		if (i >= n)
			break;
		out[i] = tmp[n - 1 - i];
	}
	return n;
}

SEC("sockops")
int redis_sockops(struct bpf_sock_ops *skops)
{
	__u64 cookie;

	if (skops->op != BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB)
		return 0;
	if (skops->local_port != REDIS_PORT)
		return 0;

	cookie = bpf_get_socket_cookie(skops);
	bpf_sock_hash_update(skops, &sockhash, &cookie, BPF_ANY);
	return 0;
}

SEC("sk_skb/verdict")
int redis_verdict(struct __sk_buff *skb)
{
	struct scratch *sc;
	struct redis_cache_entry *ent;
	struct redis_stats *st;
	__u64 cookie;
	__u32 hash;
	int len;
	int rlen, n, i;

	st = get_stats();
	sc = get_scratch();
	len = skb->len;
	if (st) {
		st->verdict_calls++;
		st->skb_len_sum += len;
		if ((unsigned int)len > st->skb_len_max)
			st->skb_len_max = len;
		if (len <= 32)
			st->len_le_32++;
		else if (len <= 64)
			st->len_le_64++;
		else if (len <= 256)
			st->len_le_256++;
		else if (len <= 512)
			st->len_le_512++;
		else
			st->len_gt_512++;
	}
	if (!sc || len < 1 || len > REDIS_MAX_CMD) {
		if (st)
			st->other++;
		goto pass;
	}
	len &= (REDIS_MAX_CMD - 1);
	if (len == 0)
		len = REDIS_MAX_CMD;
	if (bpf_skb_load_bytes(skb, 0, sc->buf, len) < 0) {
		if (st)
			st->other++;
		goto pass;
	}
	if (parse_one_cmd(sc->buf, len, &sc->cmd) < 0) {
		if (st) {
			if (len < 8 || sc->buf[0] == '*')
				st->partial++;
			else
				st->other++;
		}
		goto pass;
	}
	if (sc->cmd.cmd_len != len) {
		if (st)
			st->coalesced++;
		goto pass;
	}
	if (st)
		st->single_cmd++;

	cookie = bpf_get_socket_cookie(skb);
	hash = fnv1a(sc->cmd.key, sc->cmd.klen);
	{
		struct redis_conn_key ck = {
			.remote_ip4 = skb->remote_ip4,
			.remote_port = skb->remote_port,
			.local_port = skb->local_port,
		};

		if (sc->cmd.is_set) {
			if (st)
				st->set_recv_count++;
			cache_invalidate(sc->cmd.key, sc->cmd.klen);
			goto pass;
		}

		if (!sc->cmd.is_get)
			goto pass;

		if (st)
			st->get_recv_count++;

		ent = bpf_map_lookup_elem(&cache_map, &hash);
		if (!ent || !ent->valid || ent->hash != hash ||
		    !key_equal(ent->key, ent->klen, sc->cmd.key, sc->cmd.klen) ||
		    ent->vlen == 0 || ent->vlen > REDIS_MAX_VAL) {
			if (st)
				st->miss_count++;
			pending_push(&ck, sc->cmd.key, sc->cmd.klen, sc);
			goto pass;
		}
	}

	{
		int zi;

#pragma unroll
		for (zi = 0; zi < REDIS_MAX_VAL + 16; zi++)
			sc->reply[zi] = 0;
	}
	sc->reply[0] = '$';
	n = uitoa(ent->vlen, sc->reply + 1);
	rlen = 1 + n;
	if (rlen < 2 || rlen + 2 + (int)ent->vlen + 2 > REDIS_MAX_VAL + 16)
		goto pass;
	sc->reply[rlen++] = '\r';
	sc->reply[rlen++] = '\n';
#pragma unroll
	for (i = 0; i < REDIS_MAX_VAL; i++) {
		if (i >= (int)ent->vlen)
			break;
		if (rlen >= REDIS_MAX_VAL + 16)
			goto pass;
		sc->reply[rlen++] = ent->val[i];
	}
	if (rlen + 1 >= REDIS_MAX_VAL + 16)
		goto pass;
	sc->reply[rlen++] = '\r';
	sc->reply[rlen++] = '\n';

	if (rlen < 1 || rlen > REDIS_MAX_VAL + 16)
		goto pass;
	/*
	 * On this stock kernel, SK_SKB verdict TX of a grown skb is
	 * unreliable: a later reply can sit corked until the client
	 * closes. Stream parser TX uses strparser full_len, which
	 * adjust_room does not update, so a grown reply is truncated.
	 * Offload only when the RESP reply fits in the request skb.
	 */
	if (rlen > len)
		goto pass;
	if (bpf_skb_change_tail(skb, rlen, 0) < 0)
		goto pass;
	if (bpf_skb_store_bytes(skb, 0, sc->reply, rlen, 0) < 0)
		return SK_DROP;
	if (st)
		st->hit_count++;
	if (bpf_sk_redirect_hash(skb, &sockhash, &cookie, 0) == SK_DROP)
		return SK_DROP;
	return SK_PASS;

pass:
	if (st)
		st->pass_count++;
	return SK_PASS;
}

SEC("sk_msg")
int redis_sk_msg(struct sk_msg_md *msg)
{
	struct scratch *sc;
	struct redis_stats *st;
	char *data;
	char *end;
	struct redis_conn_key ck;
	int len = msg->size;
	int pos = 0;
	int vlen = 0;
	int klen = 0;
	int i;
	__u32 hash;

	st = get_stats();
	sc = get_scratch();
	if (!sc || len <= 0 || len > REDIS_MAX_VAL + 16)
		return SK_PASS;
	if (bpf_msg_pull_data(msg, 0, len, 0) < 0)
		return SK_PASS;

	data = (char *)(long)msg->data;
	end = (char *)(long)msg->data_end;
#pragma unroll
	for (i = 0; i < REDIS_MAX_VAL + 16; i++) {
		if (i >= len)
			break;
		if (data + i + 1 > end)
			return SK_PASS;
		sc->buf[i] = data[i];
	}

	ck.remote_ip4 = msg->remote_ip4;
	ck.remote_port = msg->remote_port;
	ck.local_port = msg->local_port;
	if (sc->buf[0] != '$')
		return SK_PASS;
	if (pending_pop(&ck, sc->key, &klen) < 0)
		return SK_PASS;
	if (st)
		st->get_resp_count++;

	if (len >= 2 && sc->buf[1] == '-')
		return SK_PASS;

	pos = 1;
	if (parse_uint(sc->buf, len, &pos, &vlen) < 0)
		return SK_PASS;
	if (vlen <= 0 || vlen > REDIS_MAX_VAL)
		return SK_PASS;
	if (skip_crlf(sc->buf, len, &pos) < 0)
		return SK_PASS;
	if (pos + vlen + 2 > len)
		return SK_PASS;

	hash = fnv1a(sc->key, klen);
	sc->ent.hash = hash;
	sc->ent.klen = klen;
	sc->ent.vlen = vlen;
	sc->ent.valid = 1;
	zero_key(sc->ent.key);
	zero_val(sc->ent.val);
	copy_key(sc->ent.key, sc->key);
#pragma unroll
	for (i = 0; i < REDIS_MAX_VAL; i++) {
		int off = pos + i;

		if (i >= vlen)
			break;
		if (off < 0 || off >= len || off >= REDIS_MAX_CMD)
			return SK_PASS;
		off &= (REDIS_MAX_CMD - 1);
		sc->ent.val[i] = sc->buf[off];
	}
	bpf_map_update_elem(&cache_map, &hash, &sc->ent, BPF_ANY);
	if (st)
		st->update_count++;
	return SK_PASS;
}
