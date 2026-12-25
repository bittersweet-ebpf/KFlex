// SPDX-License-Identifier: GPL-2.0
/*
 * Redis GET look-aside cache for kernel TLS sockets.
 *
 * Stock 7.3 rejects sockmap on TLS ULP sockets, so this baseline keeps the
 * same single-command policy as the earlier sockmap cache but hooks the
 * socket after kTLS decrypt:
 *   GET hit  -> consume request, send cached reply
 *   GET miss -> remember key, pass to Redis, fill cache from sendmsg
 *   SET      -> invalidate, pass to Redis
 */
#define pr_fmt(fmt) "redis_ktls: " fmt

#include <linux/atomic.h>
#include <linux/debugfs.h>
#include <linux/fs.h>
#include <linux/hashtable.h>
#include <linux/in.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/net.h>
#include <linux/poll.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uio.h>
#include <linux/wait.h>
#include <linux/workqueue.h>
#include <linux/seq_file.h>
#include <net/inet_connection_sock.h>
#include <net/inet_sock.h>
#include <net/sock.h>
#include <net/tcp.h>
#include <net/tls.h>

#define REDIS_PORT		6379
#define REDIS_MAX_KEY		64
#define REDIS_MAX_VAL		128
#define REDIS_PEEK_MAX		8192
#define REDIS_CACHE_ENTRIES	65536
#define REDIS_REPLY_MAX		(REDIS_MAX_VAL + 16)
#define CONN_HASH_BITS		10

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
};

struct redis_conn {
	struct hlist_node hnode;
	struct sock *sk;
	struct proto *orig_prot;
	struct proto *tcp_prot;
	const struct proto_ops *orig_ops;
	void (*orig_data_ready)(struct sock *sk);
	struct redis_pending pending;
	struct work_struct work;
	spinlock_t lock;
	bool detached;
	bool work_queued;
	bool ktls_rx_armed;
	u32 pending_passthrough;
};

static int port = REDIS_PORT;
module_param(port, int, 0444);

static DEFINE_HASHTABLE(conn_htable, CONN_HASH_BITS);
static DEFINE_SPINLOCK(conn_lock);
static struct proto hook_prot;
static struct proto hook_tls_prot;
static struct proto_ops hook_tls_ops;
static bool hook_prot_ready;
static bool hook_tls_prot_ready;
static bool hook_tls_ops_ready;
static struct kretprobe accept_krp;
static struct kprobe tls_init_kp;
static struct kprobe tls_close_kp;
static struct kprobe tls_rx_kp;
static struct kretprobe tls_init_krp;
static struct kretprobe tls_prot_krp;
static struct kretprobe tls_rx_krp;
static bool tls_probes_ready;
static struct workqueue_struct *redis_wq;
static struct dentry *dbg_dir;
static struct redis_cache_entry *cache_tbl;
static DEFINE_SPINLOCK(cache_lock);
static struct redis_stats stats;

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
	int v = 0, n = 0;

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
	int pos = 0, nargs = 0, clen = 0, rc;

	memset(cmd, 0, sizeof(*cmd));
	if (len <= 0)
		return PARSE_NEED_MORE;
	if (buf[0] != '*')
		return PARSE_OTHER;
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
	if (clen == 3 && cmd->verb[0] == 'G' && cmd->verb[1] == 'E' &&
	    cmd->verb[2] == 'T' && nargs == 2) {
		cmd->is_get = 1;
		cmd->cmd_len = pos;
		return (pos == len) ? PARSE_OK : PARSE_OTHER;
	}
	if (clen == 3 && cmd->verb[0] == 'S' && cmd->verb[1] == 'E' &&
	    cmd->verb[2] == 'T' && nargs == 3) {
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
	int n = 0, x = vlen, nd = 0;
	char digits[4];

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

static struct redis_conn *conn_lookup(struct sock *sk)
{
	struct redis_conn *c;

	hash_for_each_possible(conn_htable, c, hnode, (unsigned long)sk) {
		if (c->sk == sk)
			return c;
	}
	return NULL;
}

static void cache_invalidate(const char *key, int klen)
{
	u32 hash = fnv1a(key, klen);
	struct redis_cache_entry *e = &cache_tbl[hash % REDIS_CACHE_ENTRIES];

	spin_lock(&cache_lock);
	if (e->valid && e->hash == hash && e->klen == (u32)klen &&
	    memcmp(e->key, key, klen) == 0) {
		e->valid = 0;
		atomic64_inc(&stats.invalidation_count);
	}
	spin_unlock(&cache_lock);
}

static int cache_lookup(const char *key, int klen, char *val, int *vlen)
{
	u32 hash = fnv1a(key, klen);
	struct redis_cache_entry *e = &cache_tbl[hash % REDIS_CACHE_ENTRIES];
	int hit = 0;

	spin_lock(&cache_lock);
	if (e->valid && e->hash == hash && e->klen == (u32)klen &&
	    e->vlen > 0 && e->vlen <= REDIS_MAX_VAL &&
	    memcmp(e->key, key, klen) == 0) {
		memcpy(val, e->val, e->vlen);
		*vlen = e->vlen;
		hit = 1;
	}
	spin_unlock(&cache_lock);
	return hit;
}

static void cache_store(const char *key, int klen, const char *val, int vlen)
{
	u32 hash = fnv1a(key, klen);
	struct redis_cache_entry *e = &cache_tbl[hash % REDIS_CACHE_ENTRIES];

	spin_lock(&cache_lock);
	e->hash = hash;
	e->klen = klen;
	e->vlen = vlen;
	e->valid = 1;
	memset(e->key, 0, sizeof(e->key));
	memset(e->val, 0, sizeof(e->val));
	memcpy(e->key, key, klen);
	memcpy(e->val, val, vlen);
	atomic64_inc(&stats.update_count);
	spin_unlock(&cache_lock);
}

static int tls_recv(struct redis_conn *c, u8 *dst, size_t len, int flags)
{
	struct kvec iov = { .iov_base = dst, .iov_len = len };
	struct msghdr msg = { .msg_flags = flags | MSG_NOSIGNAL };

	if (!c->orig_prot || !c->orig_prot->recvmsg)
		return -EINVAL;
	iov_iter_kvec(&msg.msg_iter, ITER_DEST, &iov, 1, len);
	return c->orig_prot->recvmsg(c->sk, &msg, len, flags);
}

static int tls_send(struct redis_conn *c, const u8 *buf, size_t len)
{
	size_t sent = 0;

	if (!c->orig_prot || !c->orig_prot->sendmsg)
		return -EINVAL;
	while (sent < len) {
		struct kvec iov = {
			.iov_base = (void *)(buf + sent),
			.iov_len = len - sent,
		};
		struct msghdr msg = { .msg_flags = MSG_NOSIGNAL | MSG_DONTWAIT };
		int ret;

		iov_iter_kvec(&msg.msg_iter, ITER_SOURCE, &iov, 1, len - sent);
		ret = c->orig_prot->sendmsg(c->sk, &msg, len - sent);
		if (ret <= 0)
			return ret;
		sent += ret;
	}
	return 0;
}

static void redis_data_ready(struct sock *sk);
static void rehook_ulp(struct sock *sk);
static __poll_t redis_tls_poll(struct file *file, struct socket *sock,
			       struct poll_table_struct *wait);

static void conn_queue_work(struct redis_conn *c)
{
	unsigned long flags;
	bool queued = false;

	spin_lock_irqsave(&c->lock, flags);
	if (!c->detached && !c->work_queued) {
		c->work_queued = true;
		queued = true;
	}
	spin_unlock_irqrestore(&c->lock, flags);
	if (queued && redis_wq)
		queue_work(redis_wq, &c->work);
}

static void redis_worker(struct work_struct *work)
{
	struct redis_conn *c = container_of(work, struct redis_conn, work);
	struct sock *sk = c->sk;
	u8 *peek_buf;
	u8 consume_buf[512];
	char reply[REDIS_REPLY_MAX];
	char val[REDIS_MAX_VAL];
	bool wake = false;

	peek_buf = kmalloc(REDIS_PEEK_MAX, GFP_KERNEL);
	if (!peek_buf) {
		unsigned long flags;

		spin_lock_irqsave(&c->lock, flags);
		c->work_queued = false;
		spin_unlock_irqrestore(&c->lock, flags);
		return;
	}

	for (;;) {
		struct redis_cmd cmd;
		unsigned long flags;
		int peeked, rc, vlen = 0, n;
		size_t left;

		spin_lock_irqsave(&c->lock, flags);
		if (c->detached) {
			c->work_queued = false;
			spin_unlock_irqrestore(&c->lock, flags);
			break;
		}
		spin_unlock_irqrestore(&c->lock, flags);

		if (!tls_sw_has_ctx_rx(sk)) {
			spin_lock_irqsave(&c->lock, flags);
			c->pending_passthrough++;
			c->work_queued = false;
			spin_unlock_irqrestore(&c->lock, flags);
			wake = true;
			break;
		}

		rehook_ulp(sk);
		peeked = tls_recv(c, peek_buf, REDIS_PEEK_MAX,
				  MSG_PEEK | MSG_DONTWAIT);
		if (peeked <= 0) {
			spin_lock_irqsave(&c->lock, flags);
			c->work_queued = false;
			spin_unlock_irqrestore(&c->lock, flags);
			break;
		}

		rc = parse_one_cmd((char *)peek_buf, peeked, &cmd);
		if (rc == PARSE_NEED_MORE) {
			if (peeked >= REDIS_PEEK_MAX)
				rc = PARSE_OTHER;
			else {
				spin_lock_irqsave(&c->lock, flags);
				c->work_queued = false;
				spin_unlock_irqrestore(&c->lock, flags);
				break;
			}
		}

		if (rc == PARSE_OK && cmd.is_set) {
			atomic64_inc(&stats.set_recv_count);
			cache_invalidate(cmd.key, cmd.klen);
			rc = PARSE_OTHER;
		}

		if (rc == PARSE_OK && cmd.is_get) {
			atomic64_inc(&stats.get_recv_count);
			if (cache_lookup(cmd.key, cmd.klen, val, &vlen)) {
				int rlen = format_bulk_reply(reply, val, vlen);

				left = cmd.cmd_len;
				while (left > 0) {
					size_t chunk = min_t(size_t, left,
							     sizeof(consume_buf));

					n = tls_recv(c, consume_buf, chunk,
						     MSG_DONTWAIT);
					if (n <= 0)
						break;
					left -= (size_t)n;
				}
				if (left == 0) {
					tls_send(c, reply, rlen);
					atomic64_inc(&stats.hit_count);
					continue;
				}
			} else {
				c->pending.waiting = 1;
				c->pending.klen = cmd.klen;
				memcpy(c->pending.key, cmd.key, cmd.klen);
				atomic64_inc(&stats.miss_count);
			}
		}

		atomic64_inc(&stats.pass_count);
		spin_lock_irqsave(&c->lock, flags);
		c->pending_passthrough++;
		c->work_queued = false;
		spin_unlock_irqrestore(&c->lock, flags);
		wake = true;
		break;
	}

	kfree(peek_buf);
	if (wake) {
		if (c->orig_data_ready && c->orig_data_ready != redis_data_ready)
			c->orig_data_ready(sk);
		{
			struct socket_wq *wq;

			rcu_read_lock();
			wq = rcu_dereference(sk->sk_wq);
			if (wq)
				wake_up_interruptible_sync_poll(&wq->wait,
								EPOLLIN | EPOLLPRI |
								EPOLLRDNORM |
								EPOLLRDBAND);
			rcu_read_unlock();
		}
	}
}

static void redis_data_ready(struct sock *sk)
{
	struct redis_conn *c;
	void (*orig)(struct sock *sk) = NULL;
	unsigned long flags;

	rehook_ulp(sk);
	spin_lock_irqsave(&conn_lock, flags);
	c = conn_lookup(sk);
	if (c)
		orig = c->orig_data_ready;
	spin_unlock_irqrestore(&conn_lock, flags);
	if (!c) {
		if (sk->sk_data_ready && sk->sk_data_ready != redis_data_ready)
			sk->sk_data_ready(sk);
		return;
	}

	spin_lock_irqsave(&c->lock, flags);
	if (c->detached || c->pending_passthrough > 0) {
		spin_unlock_irqrestore(&c->lock, flags);
		if (orig)
			orig(sk);
		return;
	}
	spin_unlock_irqrestore(&c->lock, flags);

	if (tls_sw_has_ctx_rx(sk))
		conn_queue_work(c);
	else if (orig)
		orig(sk);
}

static int redis_sendmsg(struct sock *sk, struct msghdr *msg, size_t size)
{
	struct redis_conn *c;
	struct proto *orig;
	u8 buf[REDIS_REPLY_MAX + 32];
	size_t copied = 0;
	int ret;

	rehook_ulp(sk);
	spin_lock_bh(&conn_lock);
	c = conn_lookup(sk);
	orig = c ? c->orig_prot : sk->sk_prot_creator;
	spin_unlock_bh(&conn_lock);

	if (c && size > 0) {
		struct iov_iter iter = msg->msg_iter;
		size_t n = min_t(size_t, size, sizeof(buf));

		copied = copy_from_iter(buf, n, &iter);
	}

	ret = orig->sendmsg(sk, msg, size);
	if (c && ret > 0) {
		unsigned long flags;
		int pos = 0, vlen = 0;

		if (c->pending.waiting && copied >= 4 && buf[0] == '$') {
			atomic64_inc(&stats.get_resp_count);
			c->pending.waiting = 0;
			if (!(copied >= 5 && buf[1] == '-')) {
				pos = 1;
				if (parse_uint((char *)buf, (int)copied, &pos, &vlen) == 0 &&
				    vlen > 0 && vlen <= REDIS_MAX_VAL &&
				    skip_crlf((char *)buf, (int)copied, &pos) == 0 &&
				    pos + vlen + 2 <= (int)copied)
					cache_store(c->pending.key, c->pending.klen,
						    (char *)buf + pos, vlen);
			}
		}
		spin_lock_irqsave(&c->lock, flags);
		if (c->pending_passthrough > 0)
			c->pending_passthrough--;
		spin_unlock_irqrestore(&c->lock, flags);
		if (tls_sw_has_ctx_rx(sk))
			conn_queue_work(c);
	}
	return ret;
}

static int redis_recvmsg(struct sock *sk, struct msghdr *msg, size_t len,
			 int flags)
{
	struct redis_conn *c;
	int (*orig)(struct sock *, struct msghdr *, size_t, int);
	int ret;

	rehook_ulp(sk);
	spin_lock_bh(&conn_lock);
	c = conn_lookup(sk);
	orig = (c && c->orig_prot) ? c->orig_prot->recvmsg :
	       sk->sk_prot_creator->recvmsg;
	spin_unlock_bh(&conn_lock);

	if (c) {
		while (!READ_ONCE(c->detached) &&
		       READ_ONCE(c->pending_passthrough) == 0 &&
		       tls_sw_has_ctx_rx(sk)) {
			if (sk->sk_err || (sk->sk_shutdown & RCV_SHUTDOWN) ||
			    sk->sk_state == TCP_CLOSE)
				break;
			if (flags & MSG_DONTWAIT)
				return -EAGAIN;
			if (signal_pending(current))
				return -ERESTARTSYS;
			wait_event_interruptible(*sk_sleep(sk),
						 READ_ONCE(c->detached) ||
						 READ_ONCE(c->pending_passthrough) > 0 ||
						 sk->sk_err ||
						 (sk->sk_shutdown & RCV_SHUTDOWN) ||
						 sk->sk_state == TCP_CLOSE);
		}
	}
	ret = orig(sk, msg, len, flags);
	return ret;
}

static void redis_close(struct sock *sk, long timeout)
{
	struct redis_conn *c;
	struct proto *orig;
	unsigned long flags;

	spin_lock_irqsave(&conn_lock, flags);
	c = conn_lookup(sk);
	if (c) {
		hash_del(&c->hnode);
		orig = c->orig_prot;
		if (!orig || orig->close == redis_close)
			orig = c->tcp_prot;
	} else {
		orig = sk->sk_prot_creator;
	}
	spin_unlock_irqrestore(&conn_lock, flags);

	if (c) {
		spin_lock_irqsave(&c->lock, flags);
		c->detached = true;
		spin_unlock_irqrestore(&c->lock, flags);
		write_lock_bh(&sk->sk_callback_lock);
		if (sk->sk_data_ready == redis_data_ready)
			sk->sk_data_ready = c->orig_data_ready;
		write_unlock_bh(&sk->sk_callback_lock);
		if (c->orig_prot && c->orig_prot->close != redis_close)
			WRITE_ONCE(sk->sk_prot, c->orig_prot);
		else if (c->tcp_prot)
			WRITE_ONCE(sk->sk_prot, c->tcp_prot);
		cancel_work_sync(&c->work);
		sock_put(sk);
		kfree(c);
	}
	if (orig && orig->close && orig->close != redis_close)
		orig->close(sk, timeout);
}

static struct proto *get_hook_prot(struct sock *sk, bool tls)
{
	if (tls) {
		if (sk->sk_prot->recvmsg == redis_recvmsg)
			return sk->sk_prot;
		hook_tls_prot = *sk->sk_prot;
		hook_tls_prot.sendmsg = redis_sendmsg;
		hook_tls_prot.recvmsg = redis_recvmsg;
		hook_tls_prot.close = redis_close;
		smp_store_release(&hook_tls_prot_ready, true);
		return &hook_tls_prot;
	}
	if (sk->sk_prot->sendmsg != tcp_sendmsg)
		return NULL;
	if (!hook_prot_ready) {
		hook_prot = *sk->sk_prot;
		hook_prot.sendmsg = redis_sendmsg;
		hook_prot.recvmsg = redis_recvmsg;
		hook_prot.close = redis_close;
		hook_prot_ready = true;
	}
	return &hook_prot;
}

static __poll_t redis_tls_poll(struct file *file, struct socket *sock,
			       struct poll_table_struct *wait)
{
	struct sock *sk = sock->sk;
	struct redis_conn *c;
	const struct proto_ops *orig_ops = sock->ops;
	__poll_t mask;

	rehook_ulp(sk);
	spin_lock_bh(&conn_lock);
	c = conn_lookup(sk);
	if (c && c->orig_ops)
		orig_ops = c->orig_ops;
	spin_unlock_bh(&conn_lock);

	mask = orig_ops->poll(file, sock, wait);
	if (c && tls_sw_has_ctx_rx(sk) &&
	    READ_ONCE(c->pending_passthrough) == 0 &&
	    !(sk->sk_shutdown & RCV_SHUTDOWN) &&
	    sk->sk_state == TCP_ESTABLISHED)
		mask &= ~(EPOLLIN | EPOLLRDNORM | EPOLLPRI);
	if (c && tls_sw_has_ctx_rx(sk) &&
	    READ_ONCE(c->pending_passthrough) > 0 &&
	    !(sk->sk_shutdown & RCV_SHUTDOWN) &&
	    sk->sk_state == TCP_ESTABLISHED)
		mask |= EPOLLIN | EPOLLRDNORM;
	return mask;
}

static void rehook_ulp(struct sock *sk)
{
	struct redis_conn *c;
	struct proto *p;

	if (!sk || !inet_csk_has_ulp(sk))
		return;
	spin_lock_bh(&conn_lock);
	c = conn_lookup(sk);
	spin_unlock_bh(&conn_lock);
	if (!c || READ_ONCE(c->detached))
		return;
	p = get_hook_prot(sk, true);
	if (!p)
		return;
	write_lock_bh(&sk->sk_callback_lock);
	if (sk->sk_prot != p && sk->sk_prot->recvmsg != redis_recvmsg) {
		c->orig_prot = sk->sk_prot;
		WRITE_ONCE(sk->sk_prot, p);
	}
	if (sk->sk_data_ready != redis_data_ready &&
	    sk->sk_data_ready != c->orig_data_ready)
		c->orig_data_ready = sk->sk_data_ready;
	if (c->orig_data_ready == redis_data_ready)
		c->orig_data_ready = NULL;
	sk->sk_data_ready = redis_data_ready;
	if (sk->sk_socket) {
		if (sk->sk_socket->ops != &hook_tls_ops)
			c->orig_ops = sk->sk_socket->ops;
		if (unlikely(!READ_ONCE(hook_tls_ops_ready))) {
			hook_tls_ops = *sk->sk_socket->ops;
			hook_tls_ops.poll = redis_tls_poll;
			smp_store_release(&hook_tls_ops_ready, true);
		}
		WRITE_ONCE(sk->sk_socket->ops, &hook_tls_ops);
	}
	write_unlock_bh(&sk->sk_callback_lock);
	if (tls_sw_has_ctx_rx(sk) && !READ_ONCE(c->ktls_rx_armed)) {
		unsigned long flags;

		spin_lock_irqsave(&c->lock, flags);
		c->ktls_rx_armed = true;
		c->pending_passthrough = 0;
		spin_unlock_irqrestore(&c->lock, flags);
	}
}

static void prepare_tls_init(struct sock *sk)
{
	struct redis_conn *c;

	if (!sk)
		return;
	spin_lock_bh(&conn_lock);
	c = conn_lookup(sk);
	spin_unlock_bh(&conn_lock);
	if (!c || READ_ONCE(c->detached) || !c->tcp_prot)
		return;
	write_lock_bh(&sk->sk_callback_lock);
	WRITE_ONCE(sk->sk_prot, c->tcp_prot);
	write_unlock_bh(&sk->sk_callback_lock);
}

static int accept_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct sock *sk = (struct sock *)regs_return_value(regs);
	struct redis_conn *c;
	struct proto *p;

	if (!sk || IS_ERR(sk) || sk->sk_family != AF_INET)
		return 0;
	if (inet_sk(sk)->inet_num != (u16)port)
		return 0;
	p = get_hook_prot(sk, false);
	if (!p)
		return 0;
	c = kzalloc(sizeof(*c), GFP_ATOMIC);
	if (!c)
		return 0;
	spin_lock_init(&c->lock);
	INIT_WORK(&c->work, redis_worker);
	sock_hold(sk);
	c->sk = sk;
	c->orig_prot = sk->sk_prot;
	c->tcp_prot = sk->sk_prot;
	write_lock_bh(&sk->sk_callback_lock);
	c->orig_data_ready = sk->sk_data_ready;
	sk->sk_data_ready = redis_data_ready;
	WRITE_ONCE(sk->sk_prot, p);
	write_unlock_bh(&sk->sk_callback_lock);
	spin_lock_bh(&conn_lock);
	hash_add(conn_htable, &c->hnode, (unsigned long)sk);
	spin_unlock_bh(&conn_lock);
	return 0;
}

struct tls_probe_data {
	struct sock *sk;
};

static int tls_probe_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct tls_probe_data *d = (void *)ri->data;

	d->sk = (struct sock *)regs_get_kernel_argument(regs, 0);
	return 0;
}

static int tls_init_pre(struct kprobe *kp, struct pt_regs *regs)
{
	(void)kp;
	prepare_tls_init((struct sock *)regs_get_kernel_argument(regs, 0));
	return 0;
}

static void redis_conn_drop(struct redis_conn *c)
{
	struct sock *sk = c->sk;
	unsigned long flags;

	spin_lock_irqsave(&c->lock, flags);
	if (c->detached) {
		spin_unlock_irqrestore(&c->lock, flags);
		return;
	}
	c->detached = true;
	spin_unlock_irqrestore(&c->lock, flags);

	spin_lock_bh(&conn_lock);
	hash_del(&c->hnode);
	spin_unlock_bh(&conn_lock);

	write_lock_bh(&sk->sk_callback_lock);
	if (sk->sk_data_ready == redis_data_ready)
		sk->sk_data_ready = c->orig_data_ready;
	write_unlock_bh(&sk->sk_callback_lock);
	if (c->orig_prot && c->orig_prot->close != redis_close)
		WRITE_ONCE(sk->sk_prot, c->orig_prot);
	else if (c->tcp_prot)
		WRITE_ONCE(sk->sk_prot, c->tcp_prot);
	cancel_work_sync(&c->work);
	sock_put(sk);
	kfree(c);
}

static int tls_rx_pre(struct kprobe *kp, struct pt_regs *regs)
{
	struct sock *sk = (struct sock *)regs_get_kernel_argument(regs, 0);
	struct redis_conn *c;

	(void)kp;
	if (!sk)
		return 0;
	spin_lock_bh(&conn_lock);
	c = conn_lookup(sk);
	spin_unlock_bh(&conn_lock);
	if (!c || READ_ONCE(c->detached))
		return 0;
	write_lock_bh(&sk->sk_callback_lock);
	if (sk->sk_data_ready == redis_data_ready &&
	    c->orig_data_ready &&
	    c->orig_data_ready != redis_data_ready)
		sk->sk_data_ready = c->orig_data_ready;
	write_unlock_bh(&sk->sk_callback_lock);
	return 0;
}

static int tls_close_pre(struct kprobe *kp, struct pt_regs *regs)
{
	struct sock *sk = (struct sock *)regs_get_kernel_argument(regs, 0);
	struct redis_conn *c;

	(void)kp;
	if (!sk)
		return 0;
	spin_lock_bh(&conn_lock);
	c = conn_lookup(sk);
	spin_unlock_bh(&conn_lock);
	if (c)
		redis_conn_drop(c);
	return 0;
}

static int tls_init_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct tls_probe_data *d = (void *)ri->data;

	if (d->sk && regs_return_value(regs) == 0)
		rehook_ulp(d->sk);
	return 0;
}

static int tls_rx_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct tls_probe_data *d = (void *)ri->data;

	(void)regs;
	if (d->sk)
		rehook_ulp(d->sk);
	return 0;
}

static void tls_probes_register(void)
{
	if (tls_probes_ready)
		return;
	tls_init_kp.symbol_name = "tls_init";
	tls_init_kp.pre_handler = tls_init_pre;
	tls_close_kp.symbol_name = "tls_sk_proto_close";
	tls_close_kp.pre_handler = tls_close_pre;
	tls_rx_kp.symbol_name = "tls_sw_strparser_arm";
	tls_rx_kp.pre_handler = tls_rx_pre;
	tls_init_krp.kp.symbol_name = "tls_init";
	tls_init_krp.entry_handler = tls_probe_entry;
	tls_init_krp.handler = tls_init_ret;
	tls_init_krp.data_size = sizeof(struct tls_probe_data);
	tls_init_krp.maxactive = 64;
	tls_prot_krp.kp.symbol_name = "update_sk_prot";
	tls_prot_krp.entry_handler = tls_probe_entry;
	tls_prot_krp.handler = tls_rx_ret;
	tls_prot_krp.data_size = sizeof(struct tls_probe_data);
	tls_prot_krp.maxactive = 64;
	tls_rx_krp.kp.symbol_name = "tls_sw_strparser_arm";
	tls_rx_krp.entry_handler = tls_probe_entry;
	tls_rx_krp.handler = tls_rx_ret;
	tls_rx_krp.data_size = sizeof(struct tls_probe_data);
	tls_rx_krp.maxactive = 64;
	if (register_kprobe(&tls_init_kp))
		return;
	if (register_kprobe(&tls_close_kp)) {
		unregister_kprobe(&tls_init_kp);
		return;
	}
	if (register_kprobe(&tls_rx_kp)) {
		unregister_kprobe(&tls_close_kp);
		unregister_kprobe(&tls_init_kp);
		return;
	}
	if (register_kretprobe(&tls_init_krp)) {
		unregister_kprobe(&tls_rx_kp);
		unregister_kprobe(&tls_close_kp);
		unregister_kprobe(&tls_init_kp);
		return;
	}
	if (register_kretprobe(&tls_prot_krp)) {
		unregister_kretprobe(&tls_init_krp);
		unregister_kprobe(&tls_rx_kp);
		unregister_kprobe(&tls_close_kp);
		unregister_kprobe(&tls_init_kp);
		return;
	}
	if (register_kretprobe(&tls_rx_krp)) {
		unregister_kretprobe(&tls_prot_krp);
		unregister_kretprobe(&tls_init_krp);
		unregister_kprobe(&tls_rx_kp);
		unregister_kprobe(&tls_close_kp);
		unregister_kprobe(&tls_init_kp);
		return;
	}
	tls_probes_ready = true;
}

static int stats_show(struct seq_file *m, void *v)
{
	seq_printf(m, "STAT get_recv_count %lld\n", atomic64_read(&stats.get_recv_count));
	seq_printf(m, "STAT set_recv_count %lld\n", atomic64_read(&stats.set_recv_count));
	seq_printf(m, "STAT get_resp_count %lld\n", atomic64_read(&stats.get_resp_count));
	seq_printf(m, "STAT hit_count %lld\n", atomic64_read(&stats.hit_count));
	seq_printf(m, "STAT miss_count %lld\n", atomic64_read(&stats.miss_count));
	seq_printf(m, "STAT update_count %lld\n", atomic64_read(&stats.update_count));
	seq_printf(m, "STAT invalidation_count %lld\n", atomic64_read(&stats.invalidation_count));
	seq_printf(m, "STAT pass_count %lld\n", atomic64_read(&stats.pass_count));
	return 0;
}

static int stats_open(struct inode *inode, struct file *file)
{
	return single_open(file, stats_show, NULL);
}

static const struct file_operations stats_fops = {
	.owner = THIS_MODULE,
	.open = stats_open,
	.read = seq_read,
	.llseek = seq_lseek,
	.release = single_release,
};

static int __init redis_ktls_init(void)
{
	int err;

	cache_tbl = kvcalloc(REDIS_CACHE_ENTRIES, sizeof(*cache_tbl), GFP_KERNEL);
	if (!cache_tbl)
		return -ENOMEM;
	redis_wq = alloc_workqueue("redis_ktls", WQ_HIGHPRI | WQ_UNBOUND, 0);
	if (!redis_wq) {
		kvfree(cache_tbl);
		return -ENOMEM;
	}
	accept_krp.kp.symbol_name = "inet_csk_accept";
	accept_krp.handler = accept_ret;
	accept_krp.maxactive = 64;
	err = register_kretprobe(&accept_krp);
	if (err)
		goto err_wq;
	tls_probes_register();
	dbg_dir = debugfs_create_dir("ebpf_redis", NULL);
	if (!IS_ERR_OR_NULL(dbg_dir))
		debugfs_create_file("stats", 0444, dbg_dir, NULL, &stats_fops);
	pr_info("loaded (port=%d)\n", port);
	return 0;
err_wq:
	destroy_workqueue(redis_wq);
	kvfree(cache_tbl);
	return err;
}

static void __exit redis_ktls_exit(void)
{
	struct redis_conn *c;
	struct hlist_node *tmp;
	int bkt;

	debugfs_remove_recursive(dbg_dir);
	unregister_kretprobe(&accept_krp);
	if (tls_probes_ready) {
		unregister_kretprobe(&tls_rx_krp);
		unregister_kretprobe(&tls_prot_krp);
		unregister_kretprobe(&tls_init_krp);
		unregister_kprobe(&tls_rx_kp);
		unregister_kprobe(&tls_close_kp);
		unregister_kprobe(&tls_init_kp);
	}
	spin_lock_bh(&conn_lock);
	hash_for_each_safe(conn_htable, bkt, tmp, c, hnode) {
		struct sock *sk = c->sk;

		hash_del(&c->hnode);
		spin_unlock_bh(&conn_lock);
		spin_lock_bh(&c->lock);
		c->detached = true;
		spin_unlock_bh(&c->lock);
		write_lock_bh(&sk->sk_callback_lock);
		if (sk->sk_data_ready == redis_data_ready)
			sk->sk_data_ready = c->orig_data_ready;
		write_unlock_bh(&sk->sk_callback_lock);
		if (c->orig_prot && c->orig_prot->close != redis_close)
			WRITE_ONCE(sk->sk_prot, c->orig_prot);
		else if (c->tcp_prot)
			WRITE_ONCE(sk->sk_prot, c->tcp_prot);
		cancel_work_sync(&c->work);
		sock_put(sk);
		kfree(c);
		spin_lock_bh(&conn_lock);
	}
	spin_unlock_bh(&conn_lock);
	destroy_workqueue(redis_wq);
	kvfree(cache_tbl);
	pr_info("unloaded\n");
}

module_init(redis_ktls_init);
module_exit(redis_ktls_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Redis GET cache for kernel TLS sockets");
