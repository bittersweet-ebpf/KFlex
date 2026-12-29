// SPDX-License-Identifier: GPL-2.0
/*
 * Redis plaintext TCP look-aside cache on the KFlex stream hook + runtime.
 *
 * Single-command path, matching the current eBPF cache:
 *   GET hit  -> CONSUME_REPLY
 *   GET miss -> remember key, PASSTHROUGH, fill cache from on_tx
 *   SET      -> invalidate key, PASSTHROUGH
 *   partial  -> NEED_MORE
 *   multi-command or other -> PASSTHROUGH
 *
 * Unlike the eBPF skb rewrite path, CONSUME_REPLY may send a reply
 * longer than the request.
 */
#define pr_fmt(fmt) "redis_aegean: " fmt

#include <linux/atomic.h>
#include <linux/debugfs.h>
#include <linux/err.h>
#include <linux/module.h>
#include <linux/percpu.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>

#include "aegean_rt.h"
#include "stream.h"

#define REDIS_PORT		6379
#define REDIS_MAX_KEY		64
#define REDIS_MAX_VAL		256
#define REDIS_MAX_CMD		512
#define REDIS_CACHE_ENTRIES	65536
#define REDIS_REPLY_MAX		(REDIS_MAX_VAL + 16)
#define REDIS_MEM_NAME		"kflex_redis_cache"
#define REDIS_LAYOUT_VER	2
#define REDIS_TABLE_MAGIC	0x52444754u
#define REDIS_PEEK_MAX		8192

#define FNV_OFFSET_BASIS_32	2166136261u
#define FNV_PRIME_32		16777619u

enum parse_rc {
	PARSE_NEED_MORE = 0,
	PARSE_OK,
	PARSE_OTHER,
};

struct redis_cmd {
	int is_get;
	int is_set;
	int klen;
	int cmd_len;
	char key[REDIS_MAX_KEY];
	char verb[8];
};

struct redis_cache_entry {
	u32 hash;
	u32 klen;
	u32 vlen;
	u8 valid;
	char key[REDIS_MAX_KEY];
	char val[REDIS_MAX_VAL];
};

struct redis_pending {
	u8 waiting;
	u8 klen;
	char key[REDIS_MAX_KEY];
};

struct redis_stats {
	atomic64_t get_recv_count;
	atomic64_t set_recv_count;
	atomic64_t get_resp_count;
	atomic64_t hit_count;
	atomic64_t miss_count;
	atomic64_t update_count;
	atomic64_t invalidation_count;
	atomic64_t pass_count;
	atomic64_t need_more_count;
};

struct redis_table {
	u32 magic;
	spinlock_t lock;
	struct redis_stats stats;
	struct redis_cache_entry ents[REDIS_CACHE_ENTRIES];
};

static int port = REDIS_PORT;
module_param(port, int, 0444);
MODULE_PARM_DESC(port, "Redis TCP port (default: 6379)");

static struct redis_table *g_tbl;
static char __percpu *g_reply;
static struct aegean_handle *g_handle;
static struct dentry *g_dbg_dir;
static bool g_reused;

static u32 fnv1a(const char *key, int klen)
{
	u32 hash = FNV_OFFSET_BASIS_32;
	int i;

	for (i = 0; i < klen; i++) {
		hash ^= (unsigned char)key[i];
		hash *= FNV_PRIME_32;
	}
	return hash;
}

static int parse_uint(const char *buf, int len, int *pos, int *out)
{
	int v = 0;
	int n = 0;

	while (*pos < len && buf[*pos] >= '0' && buf[*pos] <= '9') {
		v = v * 10 + (buf[*pos] - '0');
		(*pos)++;
		n++;
		if (n > 8)
			return -1;
	}
	if (n == 0)
		return -1;
	*out = v;
	return 0;
}

static int skip_crlf(const char *buf, int len, int *pos)
{
	if (*pos + 1 >= len)
		return -1;
	if (buf[*pos] != '\r' || buf[*pos + 1] != '\n')
		return -1;
	*pos += 2;
	return 0;
}

static int parse_bulk(const char *buf, int len, int *pos, char *out,
		      int out_max, int *out_len)
{
	int blen = 0;

	if (*pos >= len)
		return PARSE_NEED_MORE;
	if (buf[*pos] != '$')
		return PARSE_OTHER;
	(*pos)++;
	if (parse_uint(buf, len, pos, &blen) < 0)
		return (*pos >= len) ? PARSE_NEED_MORE : PARSE_OTHER;
	if (*pos + 1 >= len)
		return PARSE_NEED_MORE;
	if (skip_crlf(buf, len, pos) < 0)
		return PARSE_OTHER;
	if (blen <= 0 || blen > out_max)
		return PARSE_OTHER;
	if (*pos + blen + 2 > len)
		return PARSE_NEED_MORE;
	memcpy(out, buf + *pos, blen);
	*pos += blen;
	if (skip_crlf(buf, len, pos) < 0)
		return PARSE_OTHER;
	*out_len = blen;
	return PARSE_OK;
}

static int parse_one_cmd(const char *buf, int len, struct redis_cmd *cmd)
{
	int pos = 0;
	int nargs = 0;
	int clen = 0;
	int rc;

	memset(cmd, 0, sizeof(*cmd));
	if (len <= 0)
		return PARSE_NEED_MORE;
	if (buf[0] != '*')
		return PARSE_OTHER; /* TLS handshake / non-RESP */
	if (len < 8)
		return PARSE_NEED_MORE;

	pos = 1;
	if (parse_uint(buf, len, &pos, &nargs) < 0)
		return (pos >= len) ? PARSE_NEED_MORE : PARSE_OTHER;
	if (pos + 1 >= len)
		return PARSE_NEED_MORE;
	if (skip_crlf(buf, len, &pos) < 0)
		return PARSE_OTHER;
	if (nargs < 2 || nargs > 3)
		return PARSE_OTHER;

	rc = parse_bulk(buf, len, &pos, cmd->verb, 8, &clen);
	if (rc != PARSE_OK)
		return rc;
	rc = parse_bulk(buf, len, &pos, cmd->key, REDIS_MAX_KEY, &cmd->klen);
	if (rc != PARSE_OK)
		return rc;

	if (clen == 3 &&
	    (cmd->verb[0] == 'G' || cmd->verb[0] == 'g') &&
	    (cmd->verb[1] == 'E' || cmd->verb[1] == 'e') &&
	    (cmd->verb[2] == 'T' || cmd->verb[2] == 't') &&
	    nargs == 2) {
		cmd->is_get = 1;
		cmd->cmd_len = pos;
		return (pos == len) ? PARSE_OK : PARSE_OTHER;
	}

	if (clen == 3 &&
	    (cmd->verb[0] == 'S' || cmd->verb[0] == 's') &&
	    (cmd->verb[1] == 'E' || cmd->verb[1] == 'e') &&
	    (cmd->verb[2] == 'T' || cmd->verb[2] == 't') &&
	    nargs == 3) {
		int vlen = 0;

		if (pos >= len)
			return PARSE_NEED_MORE;
		if (buf[pos] != '$')
			return PARSE_OTHER;
		pos++;
		if (parse_uint(buf, len, &pos, &vlen) < 0)
			return (pos >= len) ? PARSE_NEED_MORE : PARSE_OTHER;
		if (pos + 1 >= len)
			return PARSE_NEED_MORE;
		if (skip_crlf(buf, len, &pos) < 0)
			return PARSE_OTHER;
		if (vlen < 0 || pos + vlen + 2 > len)
			return PARSE_NEED_MORE;
		pos += vlen;
		if (skip_crlf(buf, len, &pos) < 0)
			return PARSE_OTHER;
		cmd->is_set = 1;
		cmd->cmd_len = pos;
		return (pos == len) ? PARSE_OK : PARSE_OTHER;
	}

	return PARSE_OTHER;
}

static int format_bulk_reply(char *out, const char *val, int vlen)
{
	int n = 0;
	int x = vlen;
	char digits[4];
	int nd = 0;

	out[n++] = '$';
	if (x == 0) {
		out[n++] = '0';
	} else {
		while (x > 0 && nd < 4) {
			digits[nd++] = '0' + (x % 10);
			x /= 10;
		}
		while (nd > 0)
			out[n++] = digits[--nd];
	}
	out[n++] = '\r';
	out[n++] = '\n';
	memcpy(out + n, val, vlen);
	n += vlen;
	out[n++] = '\r';
	out[n++] = '\n';
	return n;
}

static struct redis_pending *conn_pending(struct kflex_stream_ctx *sctx)
{
	struct redis_pending *p = sctx->conn_priv;

	if (p)
		return p;
	p = kzalloc(sizeof(*p), GFP_ATOMIC);
	if (!p)
		return NULL;
	sctx->conn_priv = p;
	return p;
}

static void cache_invalidate(const char *key, int klen)
{
	u32 hash = fnv1a(key, klen);
	struct redis_cache_entry *e = &g_tbl->ents[hash % REDIS_CACHE_ENTRIES];

	spin_lock(&g_tbl->lock);
	if (e->valid && e->hash == hash && e->klen == (u32)klen &&
	    memcmp(e->key, key, klen) == 0) {
		e->valid = 0;
		atomic64_inc(&g_tbl->stats.invalidation_count);
	}
	spin_unlock(&g_tbl->lock);
}

static int cache_lookup(const char *key, int klen, char *val, int *vlen)
{
	u32 hash = fnv1a(key, klen);
	struct redis_cache_entry *e = &g_tbl->ents[hash % REDIS_CACHE_ENTRIES];
	int hit = 0;

	spin_lock(&g_tbl->lock);
	if (e->valid && e->hash == hash && e->klen == (u32)klen &&
	    e->vlen > 0 && e->vlen <= REDIS_MAX_VAL &&
	    memcmp(e->key, key, klen) == 0) {
		memcpy(val, e->val, e->vlen);
		*vlen = e->vlen;
		hit = 1;
	}
	spin_unlock(&g_tbl->lock);
	return hit;
}

static void cache_store(const char *key, int klen, const char *val, int vlen)
{
	u32 hash = fnv1a(key, klen);
	struct redis_cache_entry *e = &g_tbl->ents[hash % REDIS_CACHE_ENTRIES];

	spin_lock(&g_tbl->lock);
	e->hash = hash;
	e->klen = klen;
	e->vlen = vlen;
	e->valid = 1;
	memset(e->key, 0, sizeof(e->key));
	memset(e->val, 0, sizeof(e->val));
	memcpy(e->key, key, klen);
	memcpy(e->val, val, vlen);
	atomic64_inc(&g_tbl->stats.update_count);
	spin_unlock(&g_tbl->lock);
}

static enum kflex_stream_act
redis_rx(struct kflex_stream_ctx *sctx, const u8 *buf, size_t len,
	 struct kflex_stream_verdict *verdict, void *priv)
{
	struct redis_cmd cmd;
	struct redis_pending *pend;
	char *reply;
	char val[REDIS_MAX_VAL];
	int vlen = 0;
	int rc;

	(void)priv;
	if (!g_tbl)
		return KFLEX_STREAM_PASSTHROUGH;

	rc = parse_one_cmd((const char *)buf, (int)len, &cmd);
	if (rc == PARSE_NEED_MORE) {
		if (len >= REDIS_PEEK_MAX)
			return KFLEX_STREAM_PASSTHROUGH;
		atomic64_inc(&g_tbl->stats.need_more_count);
		return KFLEX_STREAM_NEED_MORE;
	}
	if (rc != PARSE_OK) {
		atomic64_inc(&g_tbl->stats.pass_count);
		return KFLEX_STREAM_PASSTHROUGH;
	}

	if (cmd.is_set) {
		atomic64_inc(&g_tbl->stats.set_recv_count);
		cache_invalidate(cmd.key, cmd.klen);
		atomic64_inc(&g_tbl->stats.pass_count);
		return KFLEX_STREAM_PASSTHROUGH;
	}

	if (!cmd.is_get) {
		atomic64_inc(&g_tbl->stats.pass_count);
		return KFLEX_STREAM_PASSTHROUGH;
	}

	atomic64_inc(&g_tbl->stats.get_recv_count);
	reply = this_cpu_ptr(g_reply);
	if (cache_lookup(cmd.key, cmd.klen, val, &vlen)) {
		int rlen = format_bulk_reply(reply, val, vlen);

		verdict->consume_len = cmd.cmd_len;
		verdict->reply_buf = reply;
		verdict->reply_len = rlen;
		atomic64_inc(&g_tbl->stats.hit_count);
		return KFLEX_STREAM_CONSUME_REPLY;
	}

	pend = conn_pending(sctx);
	if (pend) {
		pend->waiting = 1;
		pend->klen = cmd.klen;
		memcpy(pend->key, cmd.key, cmd.klen);
	}
	atomic64_inc(&g_tbl->stats.miss_count);
	atomic64_inc(&g_tbl->stats.pass_count);
	return KFLEX_STREAM_PASSTHROUGH;
}

static void redis_tx(struct kflex_stream_ctx *sctx, const u8 *buf, size_t len,
		     void *priv)
{
	struct redis_pending *pend = sctx->conn_priv;
	int pos = 0;
	int vlen = 0;

	(void)priv;
	if (!g_tbl || !pend || !pend->waiting)
		return;
	if (len < 4 || buf[0] != '$')
		return;

	atomic64_inc(&g_tbl->stats.get_resp_count);
	pend->waiting = 0;

	if (len >= 5 && buf[1] == '-')
		return;

	pos = 1;
	if (parse_uint((const char *)buf, (int)len, &pos, &vlen) < 0)
		return;
	if (vlen <= 0 || vlen > REDIS_MAX_VAL)
		return;
	if (skip_crlf((const char *)buf, (int)len, &pos) < 0)
		return;
	if (pos + vlen + 2 > (int)len)
		return;
	cache_store(pend->key, pend->klen, (const char *)buf + pos, vlen);
}

static void redis_close(struct kflex_stream_ctx *sctx, void *priv)
{
	(void)priv;
	kfree(sctx->conn_priv);
	sctx->conn_priv = NULL;
}

static int redis_stats_show(struct seq_file *m, void *v)
{
	struct redis_stats *st;

	(void)v;
	if (!g_tbl)
		return 0;
	st = &g_tbl->stats;
	seq_printf(m, "STAT get_recv_count %lld\n", atomic64_read(&st->get_recv_count));
	seq_printf(m, "STAT set_recv_count %lld\n", atomic64_read(&st->set_recv_count));
	seq_printf(m, "STAT get_resp_count %lld\n", atomic64_read(&st->get_resp_count));
	seq_printf(m, "STAT hit_count %lld\n", atomic64_read(&st->hit_count));
	seq_printf(m, "STAT miss_count %lld\n", atomic64_read(&st->miss_count));
	seq_printf(m, "STAT update_count %lld\n", atomic64_read(&st->update_count));
	seq_printf(m, "STAT invalidation_count %lld\n", atomic64_read(&st->invalidation_count));
	seq_printf(m, "STAT pass_count %lld\n", atomic64_read(&st->pass_count));
	seq_printf(m, "STAT need_more_count %lld\n", atomic64_read(&st->need_more_count));
	return 0;
}

static int redis_stats_open(struct inode *inode, struct file *file)
{
	return single_open(file, redis_stats_show, NULL);
}

static const struct file_operations redis_stats_fops = {
	.owner = THIS_MODULE,
	.open = redis_stats_open,
	.read = seq_read,
	.llseek = seq_lseek,
	.release = single_release,
};

static const struct kflex_stream_ops redis_ops = {
	.on_rx = redis_rx,
	.on_tx = redis_tx,
	.on_close = redis_close,
};

static int __init redis_aegean_init(void)
{
	struct kflex_stream_target tgt;
	struct aegean_desc desc;
	int err;

	g_reply = __alloc_percpu(REDIS_REPLY_MAX, 8);
	if (!g_reply)
		return -ENOMEM;

	g_tbl = aegean_mem_acquire(REDIS_MEM_NAME, sizeof(*g_tbl),
				   REDIS_LAYOUT_VER, &g_reused);
	if (!g_tbl) {
		err = -ENOMEM;
		goto err_reply;
	}
	if (!g_reused || g_tbl->magic != REDIS_TABLE_MAGIC) {
		memset(g_tbl, 0, sizeof(*g_tbl));
		g_tbl->magic = REDIS_TABLE_MAGIC;
		spin_lock_init(&g_tbl->lock);
	}

	memset(&tgt, 0, sizeof(tgt));
	tgt.port = (u16)port;
	memset(&desc, 0, sizeof(desc));
	desc.name = "kflex_redis";
	desc.type = KFLEX_HOOK_SOCK_STREAM;
	desc.target = &tgt;
	desc.ops = &redis_ops;

	g_handle = aegean_attach(&desc);
	if (IS_ERR(g_handle)) {
		err = PTR_ERR(g_handle);
		g_handle = NULL;
		goto err_mem;
	}

	g_dbg_dir = debugfs_create_dir("aegean_redis", NULL);
	if (!IS_ERR_OR_NULL(g_dbg_dir))
		debugfs_create_file("stats", 0444, g_dbg_dir, NULL,
				    &redis_stats_fops);

	pr_info("loaded (port=%d reused=%d)\n", port, g_reused);
	return 0;

err_mem:
	aegean_mem_put(g_tbl);
	g_tbl = NULL;
err_reply:
	free_percpu(g_reply);
	g_reply = NULL;
	return err;
}

static void __exit redis_aegean_exit(void)
{
	debugfs_remove_recursive(g_dbg_dir);
	if (g_handle)
		aegean_detach(g_handle);
	aegean_mem_put(g_tbl);
	aegean_mem_destroy(REDIS_MEM_NAME);
	free_percpu(g_reply);
	pr_info("unloaded\n");
}

module_init(redis_aegean_init);
module_exit(redis_aegean_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("KFlex Redis single-command GET cache on runtime stream hook");
