// SPDX-License-Identifier: GPL-2.0
/*
 * Plaintext TCP stream hook backend for Minimal Aegean Runtime.
 *
 * A kretprobe on inet_csk_accept attaches to new connections on registered
 * ports. on_rx peeks sk_receive_queue without advancing copied_seq. Consume
 * and reply run in a high-priority worker under lock_sock(), then drain any
 * remaining pipelined bytes. PASSTHROUGH wakes userspace and holds later
 * bytes until sendmsg completes so replies stay in request order.
 */
#define pr_fmt(fmt) "kflex_stream_hook: " fmt

#include <linux/atomic.h>
#include <linux/hashtable.h>
#include <linux/in.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/net.h>
#include <linux/percpu.h>
#include <linux/poll.h>
#include <linux/preempt.h>
#include <linux/rculist.h>
#include <linux/refcount.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uio.h>
#include <linux/wait.h>
#include <linux/workqueue.h>
#include <net/inet_sock.h>
#include <net/sock.h>
#include <net/tcp.h>

#include "aegean_rt.h"
#include "stream.h"

#define STREAM_CONN_HASH_BITS		10
#define STREAM_INLINE_REPLY		2048

struct stream_port_entry {
	struct list_head     list;
	struct rcu_head      rcu;
	u16                  port;
	struct aegean_point *pt;
};

struct stream_conn {
	struct hlist_node        hnode;
	struct list_head         list;
	struct rcu_head          rcu;
	refcount_t               refcnt;

	struct sock             *sk;
	struct aegean_point     *pt;
	u16                      port;

	void                   (*orig_data_ready)(struct sock *sk);
	struct proto            *orig_prot;
	const struct proto_ops  *orig_ops;
	struct kflex_stream_ctx  sctx;

	spinlock_t               lock;
	bool                     detached;
	bool                     work_queued;
	bool                     rx_busy;
	bool                     rx_more;
	u32                      pending_passthrough;

	bool                     has_pending_action;
	u32                      expected_seq;
	size_t                   consume_len;
	size_t                   reply_len;
	u8                      *reply_dyn;
	u8                       reply_inline[STREAM_INLINE_REPLY];

	struct work_struct       work;
};

static DEFINE_MUTEX(stream_ctrl_mutex);
static LIST_HEAD(port_list);
static int accept_probe_users;

static DEFINE_SPINLOCK(conn_table_lock);
static DEFINE_HASHTABLE(conn_htable, STREAM_CONN_HASH_BITS);
static LIST_HEAD(conn_all_list);

static DEFINE_SPINLOCK(prot_init_lock);
static struct proto stream_tcp_prot;
static struct proto stream_tcpv6_prot;
static bool stream_tcp_prot_ready;
static bool stream_tcpv6_prot_ready;

static DEFINE_SPINLOCK(ops_init_lock);
static struct proto_ops stream_inet_ops;
static struct proto_ops stream_inet6_ops;
static bool stream_inet_ops_ready;
static bool stream_inet6_ops_ready;

static struct workqueue_struct *stream_wq;
static u8 * __percpu *stream_rx_peek_bufs;

static atomic64_t stream_conn_id_seq = ATOMIC64_INIT(0);
static atomic64_t stat_conns_attached = ATOMIC64_INIT(0);
static atomic64_t stat_conns_active = ATOMIC64_INIT(0);
static atomic64_t stat_fast_replies = ATOMIC64_INIT(0);
static atomic64_t stat_passthroughs = ATOMIC64_INIT(0);

static void stream_sk_data_ready(struct sock *sk);
static void stream_sock_wake(struct sock *sk);
static int  stream_tcp_sendmsg(struct sock *sk, struct msghdr *msg, size_t size);
static int  stream_tcp_recvmsg(struct sock *sk, struct msghdr *msg, size_t len,
			       int flags);
static void stream_tcp_close(struct sock *sk, long timeout);
static __poll_t stream_tcp_poll(struct file *file, struct socket *sock,
				struct poll_table_struct *wait);

static bool stream_conn_kernel_owns(struct stream_conn *conn)
{
	return !READ_ONCE(conn->detached) &&
	       READ_ONCE(conn->pending_passthrough) == 0;
}

static void stream_conn_free_rcu(struct rcu_head *rcu)
{
	struct stream_conn *conn = container_of(rcu, struct stream_conn, rcu);

	kfree(conn->reply_dyn);
	if (conn->sk)
		sock_put(conn->sk);
	kfree(conn);
}

static inline void stream_conn_put(struct stream_conn *conn)
{
	if (refcount_dec_and_test(&conn->refcnt))
		call_rcu(&conn->rcu, stream_conn_free_rcu);
}

static inline bool stream_conn_get_unless_zero(struct stream_conn *conn)
{
	return refcount_inc_not_zero(&conn->refcnt);
}

static struct stream_conn *stream_conn_lookup_rcu(struct sock *sk)
{
	struct stream_conn *conn;

	hash_for_each_possible_rcu(conn_htable, conn, hnode, (unsigned long)sk) {
		if (conn->sk == sk)
			return conn;
	}
	return NULL;
}

static struct aegean_point *stream_port_lookup_rcu(u16 port)
{
	struct stream_port_entry *pe;

	list_for_each_entry_rcu(pe, &port_list, list) {
		if (pe->port == port)
			return pe->pt;
	}
	return NULL;
}

static size_t stream_peek_rx_queue(struct sock *sk, u8 *dst, size_t max_len,
				   u32 *out_seq, bool *has_fin)
{
	struct tcp_sock *tp = tcp_sk(sk);
	u32 seq = READ_ONCE(tp->copied_seq);
	struct sk_buff *skb;
	size_t total = 0;

	*out_seq = seq;
	*has_fin = false;

	skb_queue_walk(&sk->sk_receive_queue, skb) {
		u32 skb_seq = TCP_SKB_CB(skb)->seq;
		u32 offset;
		size_t avail, chunk;

		if (unlikely(TCP_SKB_CB(skb)->tcp_flags & TCPHDR_SYN))
			skb_seq++;

		if (before(seq, skb_seq))
			break;

		offset = seq - skb_seq;
		if (offset < skb->len) {
			avail = skb->len - offset;
			chunk = min(avail, max_len - total);
			if (skb_copy_bits(skb, offset, dst + total, chunk) < 0)
				break;
			total += chunk;
			seq += chunk;
			if (total >= max_len)
				break;
		}

		if (TCP_SKB_CB(skb)->tcp_flags & TCPHDR_FIN) {
			*has_fin = true;
			break;
		}
	}

	return total;
}

static int stream_conn_stash_reply_locked(struct stream_conn *conn,
					  const void *buf, size_t len)
{
	kfree(conn->reply_dyn);
	conn->reply_dyn = NULL;
	conn->reply_len = 0;

	if (!len)
		return 0;
	if (!buf)
		return -EINVAL;

	if (len <= STREAM_INLINE_REPLY) {
		memcpy(conn->reply_inline, buf, len);
	} else {
		conn->reply_dyn = kmalloc(len, GFP_ATOMIC);
		if (!conn->reply_dyn)
			return -ENOMEM;
		memcpy(conn->reply_dyn, buf, len);
	}

	conn->reply_len = len;
	return 0;
}

static int stream_consume_actor(read_descriptor_t *desc, struct sk_buff *skb,
				unsigned int offset, size_t len)
{
	size_t take = min_t(size_t, desc->count, len);

	desc->count -= take;
	desc->written += take;
	return (int)take;
}

static int stream_send_reply_locked(struct sock *sk, const u8 *buf, size_t len)
{
	size_t sent = 0;

	while (sent < len) {
		struct kvec iov = {
			.iov_base = (void *)(buf + sent),
			.iov_len  = len - sent,
		};
		struct msghdr msg = {
			.msg_flags = MSG_NOSIGNAL,
		};
		int ret;

		iov_iter_kvec(&msg.msg_iter, ITER_SOURCE, &iov, 1, len - sent);
		ret = tcp_sendmsg_locked(sk, &msg, len - sent);
		if (ret <= 0)
			return ret;
		sent += ret;
	}
	return 0;
}

static void stream_conn_queue_work(struct stream_conn *conn)
{
	unsigned long flags;
	bool queued = false;

	spin_lock_irqsave(&conn->lock, flags);
	if (!conn->detached && !conn->work_queued &&
	    stream_conn_get_unless_zero(conn)) {
		conn->work_queued = true;
		queued = true;
	}
	spin_unlock_irqrestore(&conn->lock, flags);
	if (queued && stream_wq)
		queue_work_on(raw_smp_processor_id(), stream_wq, &conn->work);
}

/*
 * Evaluate the active policy for one RX peek.
 * Caller must hold local_bh_disable() and rcu_read_lock().
 * On CONSUME_*, *out_cb holds a live ref that the caller MUST release
 * with aegean_exit(*out_cb) after stashing reply_buf.
 */
static enum kflex_stream_act
stream_eval_rx(struct stream_conn *conn, const u8 *peek_buf, size_t peeked,
	       struct kflex_stream_verdict *verdict, struct aegean_cb **out_cb,
	       bool *had_cb)
{
	const struct kflex_stream_ops *ops;
	struct aegean_cb *cb;
	enum kflex_stream_act act;

	*out_cb = NULL;
	*had_cb = false;
	memset(verdict, 0, sizeof(*verdict));

	cb = aegean_enter(conn->pt);
	if (!cb)
		return KFLEX_STREAM_PASSTHROUGH;

	ops = aegean_cb_ops(cb);
	if (!ops || !ops->on_rx) {
		aegean_exit(cb);
		return KFLEX_STREAM_PASSTHROUGH;
	}

	*had_cb = true;
	act = ops->on_rx(&conn->sctx, peek_buf, peeked, verdict,
			 aegean_cb_priv(cb));
	if (act == KFLEX_STREAM_CONSUME_REPLY ||
	    act == KFLEX_STREAM_CONSUME_SILENT) {
		*out_cb = cb;
		return act;
	}

	aegean_exit(cb);
	return act;
}

static void stream_conn_worker(struct work_struct *work)
{
	struct stream_conn *conn = container_of(work, struct stream_conn, work);
	struct sock *sk = conn->sk;
	bool wake_user = false;
	u8 *local_reply = NULL;
	size_t local_reply_cap = 0;

	lock_sock(sk);

	for (;;) {
		size_t consume_len = 0;
		size_t reply_len = 0;
		u32 expected_seq = 0;
		bool do_action = false;
		unsigned long flags;

		spin_lock_irqsave(&conn->lock, flags);
		if (conn->detached) {
			conn->work_queued = false;
			conn->has_pending_action = false;
			spin_unlock_irqrestore(&conn->lock, flags);
			break;
		}

		if (conn->rx_busy) {
			conn->work_queued = false;
			spin_unlock_irqrestore(&conn->lock, flags);
			break;
		}

		if (conn->has_pending_action) {
			do_action = true;
			expected_seq = conn->expected_seq;
			consume_len = conn->consume_len;
			reply_len = conn->reply_len;
			conn->has_pending_action = false;

			if (reply_len > 0) {
				if (reply_len > local_reply_cap) {
					kfree(local_reply);
					local_reply = kmalloc(reply_len, GFP_ATOMIC);
					local_reply_cap = local_reply ? reply_len : 0;
				}
				if (local_reply) {
					const u8 *src = conn->reply_dyn ?
							conn->reply_dyn :
							conn->reply_inline;
					memcpy(local_reply, src, reply_len);
				} else {
					do_action = false;
					conn->pending_passthrough++;
					conn->work_queued = false;
					wake_user = true;
				}
			}
			kfree(conn->reply_dyn);
			conn->reply_dyn = NULL;
			conn->reply_len = 0;
		}
		spin_unlock_irqrestore(&conn->lock, flags);

		if (wake_user)
			break;

		if (do_action) {
			struct tcp_sock *tp = tcp_sk(sk);

			if (sk->sk_state != TCP_ESTABLISHED &&
			    sk->sk_state != TCP_CLOSE_WAIT) {
				spin_lock_irqsave(&conn->lock, flags);
				conn->work_queued = false;
				spin_unlock_irqrestore(&conn->lock, flags);
				wake_user = true;
				break;
			}

			if (READ_ONCE(tp->copied_seq) == expected_seq &&
			    consume_len > 0) {
				read_descriptor_t desc = {
					.count   = consume_len,
					.written = 0,
				};

				tcp_read_sock(sk, &desc, stream_consume_actor);
				if (desc.written == consume_len &&
				    reply_len > 0 && local_reply) {
					stream_send_reply_locked(sk, local_reply,
								 reply_len);
					atomic64_inc(&stat_fast_replies);
				}
			}
		}

		{
			struct aegean_cb *cb = NULL;
			struct kflex_stream_verdict verdict;
			enum kflex_stream_act act;
			bool had_cb = false;
			u8 *peek_buf;
			u32 cur_seq = 0;
			bool has_fin = false;
			size_t peeked;

			spin_lock_irqsave(&conn->lock, flags);
			if (conn->rx_busy) {
				conn->work_queued = false;
				spin_unlock_irqrestore(&conn->lock, flags);
				break;
			}
			spin_unlock_irqrestore(&conn->lock, flags);

			local_bh_disable();
			peek_buf = *this_cpu_ptr(stream_rx_peek_bufs);
			peeked = stream_peek_rx_queue(sk, peek_buf,
						      KFLEX_STREAM_PEEK_MAX,
						      &cur_seq, &has_fin);
			if (peeked == 0) {
				local_bh_enable();
				spin_lock_irqsave(&conn->lock, flags);
				if (conn->rx_more && !conn->detached) {
					conn->rx_more = false;
					spin_unlock_irqrestore(&conn->lock, flags);
					continue;
				}
				conn->work_queued = false;
				spin_unlock_irqrestore(&conn->lock, flags);
				if (has_fin ||
				    sk->sk_state != TCP_ESTABLISHED ||
				    (sk->sk_shutdown & RCV_SHUTDOWN))
					wake_user = true;
				break;
			}

			rcu_read_lock();
			act = stream_eval_rx(conn, peek_buf, peeked, &verdict,
					     &cb, &had_cb);

			if (act == KFLEX_STREAM_CONSUME_SILENT &&
			    verdict.consume_len > 0 &&
			    verdict.consume_len <= peeked) {
				size_t clen = verdict.consume_len;
				struct tcp_sock *tp = tcp_sk(sk);

				if (cb)
					aegean_exit(cb);
				rcu_read_unlock();
				local_bh_enable();

				if (READ_ONCE(tp->copied_seq) == cur_seq) {
					read_descriptor_t desc = {
						.count   = clen,
						.written = 0,
					};

					tcp_read_sock(sk, &desc, stream_consume_actor);
				}
				continue;
			}

			if (act == KFLEX_STREAM_CONSUME_REPLY &&
			    verdict.consume_len > 0 &&
			    verdict.consume_len <= peeked) {
				int st;

				spin_lock_irqsave(&conn->lock, flags);
				st = stream_conn_stash_reply_locked(conn,
								    verdict.reply_buf,
								    verdict.reply_len);
				if (st == 0) {
					conn->has_pending_action = true;
					conn->expected_seq = cur_seq;
					conn->consume_len = verdict.consume_len;
				} else {
					conn->pending_passthrough++;
					conn->work_queued = false;
					wake_user = true;
				}
				spin_unlock_irqrestore(&conn->lock, flags);

				if (cb)
					aegean_exit(cb);
				rcu_read_unlock();
				local_bh_enable();
				if (wake_user)
					break;
				continue;
			}

			if (cb)
				aegean_exit(cb);
			rcu_read_unlock();
			local_bh_enable();

			if (act == KFLEX_STREAM_NEED_MORE) {
				bool retry = false;

				spin_lock_irqsave(&conn->lock, flags);
				if (conn->rx_more) {
					conn->rx_more = false;
					retry = true;
				} else {
					conn->work_queued = false;
				}
				spin_unlock_irqrestore(&conn->lock, flags);
				if (retry)
					continue;
				if (has_fin || (sk->sk_shutdown & RCV_SHUTDOWN))
					wake_user = true;
				break;
			}

			spin_lock_irqsave(&conn->lock, flags);
			conn->pending_passthrough++;
			conn->work_queued = false;
			spin_unlock_irqrestore(&conn->lock, flags);
			if (had_cb)
				atomic64_inc(&stat_passthroughs);
			wake_user = true;
			break;
		}
	}

	release_sock(sk);
	kfree(local_reply);

	if (wake_user && conn->orig_data_ready)
		conn->orig_data_ready(sk);

	stream_conn_put(conn);
}

static void stream_sk_data_ready(struct sock *sk)
{
	struct stream_conn *conn;
	struct aegean_cb *cb;
	struct kflex_stream_verdict verdict;
	enum kflex_stream_act act;
	void (*orig_ready)(struct sock *sk) = NULL;
	unsigned long flags;
	u8 *peek_buf;
	u32 cur_seq = 0;
	bool has_fin = false;
	size_t peeked;
	bool had_cb = false;

	rcu_read_lock();
	conn = stream_conn_lookup_rcu(sk);
	if (unlikely(!conn)) {
		void (*cur_fn)(struct sock *sk) = READ_ONCE(sk->sk_data_ready);

		rcu_read_unlock();
		if (cur_fn && cur_fn != stream_sk_data_ready)
			cur_fn(sk);
		return;
	}

	orig_ready = conn->orig_data_ready;

	spin_lock_irqsave(&conn->lock, flags);
	if (unlikely(conn->detached)) {
		spin_unlock_irqrestore(&conn->lock, flags);
		rcu_read_unlock();
		if (orig_ready)
			orig_ready(sk);
		return;
	}

	if (conn->pending_passthrough > 0) {
		spin_unlock_irqrestore(&conn->lock, flags);
		rcu_read_unlock();
		if (orig_ready)
			orig_ready(sk);
		return;
	}

	if (conn->work_queued || conn->rx_busy) {
		conn->rx_more = true;
		spin_unlock_irqrestore(&conn->lock, flags);
		rcu_read_unlock();
		return;
	}
	conn->rx_busy = true;
	spin_unlock_irqrestore(&conn->lock, flags);

	local_bh_disable();
	peek_buf = *this_cpu_ptr(stream_rx_peek_bufs);
	peeked = stream_peek_rx_queue(sk, peek_buf, KFLEX_STREAM_PEEK_MAX,
				      &cur_seq, &has_fin);
	if (peeked == 0) {
		bool queued = false;

		local_bh_enable();
		spin_lock_irqsave(&conn->lock, flags);
		conn->rx_busy = false;
		if ((conn->rx_more || conn->has_pending_action) &&
		    !conn->detached && !conn->work_queued &&
		    stream_conn_get_unless_zero(conn)) {
			conn->work_queued = true;
			queued = true;
		}
		spin_unlock_irqrestore(&conn->lock, flags);
		rcu_read_unlock();
		if (queued) {
			queue_work_on(raw_smp_processor_id(), stream_wq,
				      &conn->work);
			return;
		}
		if (orig_ready &&
		    (has_fin || sk->sk_state != TCP_ESTABLISHED ||
		     (sk->sk_shutdown & RCV_SHUTDOWN)))
			orig_ready(sk);
		return;
	}

	cb = NULL;
	act = stream_eval_rx(conn, peek_buf, peeked, &verdict, &cb, &had_cb);
	if (!had_cb) {
		local_bh_enable();
		spin_lock_irqsave(&conn->lock, flags);
		conn->rx_busy = false;
		spin_unlock_irqrestore(&conn->lock, flags);
		rcu_read_unlock();
		if (orig_ready)
			orig_ready(sk);
		return;
	}

	if ((act == KFLEX_STREAM_CONSUME_REPLY ||
	     act == KFLEX_STREAM_CONSUME_SILENT) &&
	    verdict.consume_len > 0 && verdict.consume_len <= peeked) {
		size_t rlen = (act == KFLEX_STREAM_CONSUME_REPLY) ?
			      verdict.reply_len : 0;
		bool queued = false;
		bool handled = false;

		spin_lock_irqsave(&conn->lock, flags);
		conn->rx_busy = false;
		if (!conn->detached &&
		    stream_conn_stash_reply_locked(conn, verdict.reply_buf,
						   rlen) == 0) {
			conn->has_pending_action = true;
			conn->expected_seq = cur_seq;
			conn->consume_len = verdict.consume_len;
			handled = true;
			if (!conn->work_queued &&
			    stream_conn_get_unless_zero(conn)) {
				conn->work_queued = true;
				queued = true;
			} else {
				conn->rx_more = true;
			}
		}
		spin_unlock_irqrestore(&conn->lock, flags);

		if (cb)
			aegean_exit(cb);
		local_bh_enable();
		rcu_read_unlock();

		if (queued) {
			queue_work_on(raw_smp_processor_id(), stream_wq,
				      &conn->work);
			return;
		}
		if (handled)
			return;
		if (orig_ready)
			orig_ready(sk);
		return;
	}

	if (cb)
		aegean_exit(cb);
	local_bh_enable();

	if (act == KFLEX_STREAM_NEED_MORE) {
		bool queued = false;

		spin_lock_irqsave(&conn->lock, flags);
		conn->rx_busy = false;
		if (conn->rx_more && !conn->detached && !conn->work_queued &&
		    stream_conn_get_unless_zero(conn)) {
			conn->work_queued = true;
			queued = true;
		}
		spin_unlock_irqrestore(&conn->lock, flags);
		rcu_read_unlock();
		if (queued) {
			queue_work_on(raw_smp_processor_id(), stream_wq,
				      &conn->work);
			return;
		}
		if (orig_ready &&
		    (has_fin || (sk->sk_shutdown & RCV_SHUTDOWN)))
			orig_ready(sk);
		return;
	}

	spin_lock_irqsave(&conn->lock, flags);
	conn->rx_busy = false;
	if (!conn->detached)
		conn->pending_passthrough++;
	spin_unlock_irqrestore(&conn->lock, flags);
	atomic64_inc(&stat_passthroughs);

	rcu_read_unlock();
	if (orig_ready)
		orig_ready(sk);
}

static int stream_tcp_sendmsg(struct sock *sk, struct msghdr *msg, size_t size)
{
	struct stream_conn *conn = NULL;
	struct proto *orig_prot = sk->sk_prot_creator;
	u8 small_buf[512];
	u8 *tx_buf = NULL;
	size_t copied = 0;
	int ret;

	rcu_read_lock();
	conn = stream_conn_lookup_rcu(sk);
	if (conn && stream_conn_get_unless_zero(conn))
		orig_prot = conn->orig_prot;
	else
		conn = NULL;
	rcu_read_unlock();

	if (conn && size > 0 && !READ_ONCE(conn->detached)) {
		struct iov_iter iter_copy = msg->msg_iter;
		size_t to_copy = min_t(size_t, size, KFLEX_STREAM_PEEK_MAX);

		if (to_copy <= sizeof(small_buf))
			tx_buf = small_buf;
		else
			tx_buf = kmalloc(to_copy, GFP_KERNEL);

		if (tx_buf)
			copied = copy_from_iter(tx_buf, to_copy, &iter_copy);
	}

	if (conn && conn->orig_prot)
		orig_prot = conn->orig_prot;

	ret = orig_prot->sendmsg(sk, msg, size);

	if (conn) {
		if (ret > 0) {
			unsigned long flags;

			if (tx_buf && copied > 0) {
				const struct kflex_stream_ops *ops;
				struct aegean_cb *cb;
				size_t n = min_t(size_t, (size_t)ret, copied);

				rcu_read_lock();
				cb = aegean_enter(conn->pt);
				if (cb) {
					ops = aegean_cb_ops(cb);
					if (ops && ops->on_tx)
						ops->on_tx(&conn->sctx, tx_buf, n,
							   aegean_cb_priv(cb));
					aegean_exit(cb);
				}
				rcu_read_unlock();
			}

			spin_lock_irqsave(&conn->lock, flags);
			if (conn->pending_passthrough > 0)
				conn->pending_passthrough--;
			spin_unlock_irqrestore(&conn->lock, flags);

			if (!skb_queue_empty_lockless(&sk->sk_receive_queue))
				stream_conn_queue_work(conn);
		}
		stream_conn_put(conn);
	}

	if (tx_buf && tx_buf != small_buf)
		kfree(tx_buf);

	return ret;
}

static int stream_tcp_recvmsg(struct sock *sk, struct msghdr *msg, size_t len,
			      int flags)
{
	struct stream_conn *conn = NULL;
	int (*orig_recvmsg)(struct sock *sk, struct msghdr *msg, size_t len,
			    int flags) = sk->sk_prot_creator->recvmsg;
	int ret;

	rcu_read_lock();
	conn = stream_conn_lookup_rcu(sk);
	if (conn && stream_conn_get_unless_zero(conn))
		orig_recvmsg = conn->orig_prot->recvmsg;
	else
		conn = NULL;
	rcu_read_unlock();

	if (conn) {
		while (stream_conn_kernel_owns(conn)) {
			if (sk->sk_err || (sk->sk_shutdown & RCV_SHUTDOWN) ||
			    sk->sk_state == TCP_CLOSE)
				break;
			if (flags & MSG_DONTWAIT) {
				stream_conn_put(conn);
				return -EAGAIN;
			}
			if (signal_pending(current)) {
				stream_conn_put(conn);
				return -ERESTARTSYS;
			}
			wait_event_interruptible(*sk_sleep(sk),
						 !stream_conn_kernel_owns(conn) ||
						 sk->sk_err ||
						 (sk->sk_shutdown & RCV_SHUTDOWN) ||
						 sk->sk_state == TCP_CLOSE);
		}
	}

	ret = orig_recvmsg(sk, msg, len, flags);
	if (conn)
		stream_conn_put(conn);
	return ret;
}

static __poll_t stream_tcp_poll(struct file *file, struct socket *sock,
				struct poll_table_struct *wait)
{
	struct sock *sk = sock->sk;
	struct stream_conn *conn;
	const struct proto_ops *orig_ops = sock->ops;
	__poll_t mask;

	rcu_read_lock();
	conn = stream_conn_lookup_rcu(sk);
	if (conn && stream_conn_get_unless_zero(conn))
		orig_ops = conn->orig_ops ?: sock->ops;
	else
		conn = NULL;
	rcu_read_unlock();

	mask = orig_ops->poll(file, sock, wait);
	if (conn) {
		if (stream_conn_kernel_owns(conn) &&
		    !(sk->sk_shutdown & RCV_SHUTDOWN) &&
		    sk->sk_state == TCP_ESTABLISHED)
			mask &= ~(EPOLLIN | EPOLLRDNORM | EPOLLPRI);
		stream_conn_put(conn);
	}
	return mask;
}

static const struct proto_ops *stream_get_override_ops(struct sock *sk)
{
	unsigned long flags;
	struct socket *sock = sk->sk_socket;

	if (!sock || !sock->ops)
		return NULL;

	if (sk->sk_family == AF_INET) {
		if (unlikely(!READ_ONCE(stream_inet_ops_ready))) {
			spin_lock_irqsave(&ops_init_lock, flags);
			if (!stream_inet_ops_ready) {
				stream_inet_ops = *sock->ops;
				stream_inet_ops.poll = stream_tcp_poll;
				smp_store_release(&stream_inet_ops_ready, true);
			}
			spin_unlock_irqrestore(&ops_init_lock, flags);
		}
		return &stream_inet_ops;
	}

	if (sk->sk_family == AF_INET6) {
		if (unlikely(!READ_ONCE(stream_inet6_ops_ready))) {
			spin_lock_irqsave(&ops_init_lock, flags);
			if (!stream_inet6_ops_ready) {
				stream_inet6_ops = *sock->ops;
				stream_inet6_ops.poll = stream_tcp_poll;
				smp_store_release(&stream_inet6_ops_ready, true);
			}
			spin_unlock_irqrestore(&ops_init_lock, flags);
		}
		return &stream_inet6_ops;
	}

	return NULL;
}

static void stream_notify_close(struct stream_conn *conn)
{
	const struct kflex_stream_ops *ops;
	struct aegean_cb *cb;

	rcu_read_lock();
	cb = aegean_enter(conn->pt);
	if (cb) {
		ops = aegean_cb_ops(cb);
		if (ops && ops->on_close)
			ops->on_close(&conn->sctx, aegean_cb_priv(cb));
		aegean_exit(cb);
	}
	rcu_read_unlock();
}

static void stream_sock_wake(struct sock *sk)
{
	struct socket_wq *wq;

	if (!sk)
		return;
	rcu_read_lock();
	wq = rcu_dereference(sk->sk_wq);
	if (wq)
		wake_up_interruptible_sync_poll(&wq->wait,
						EPOLLIN | EPOLLPRI |
						EPOLLRDNORM | EPOLLRDBAND);
	rcu_read_unlock();
}

static bool stream_conn_detach(struct stream_conn *conn)
{
	struct sock *sk = conn->sk;
	unsigned long flags;

	spin_lock_irqsave(&conn_table_lock, flags);
	if (conn->detached) {
		spin_unlock_irqrestore(&conn_table_lock, flags);
		return false;
	}

	spin_lock(&conn->lock);
	conn->detached = true;
	spin_unlock(&conn->lock);

	hash_del_rcu(&conn->hnode);
	list_del_init(&conn->list);
	spin_unlock_irqrestore(&conn_table_lock, flags);

	write_lock_bh(&sk->sk_callback_lock);
	if (sk->sk_data_ready == stream_sk_data_ready)
		sk->sk_data_ready = conn->orig_data_ready;
	write_unlock_bh(&sk->sk_callback_lock);

	if (conn->orig_prot && conn->orig_prot->close != stream_tcp_close)
		WRITE_ONCE(sk->sk_prot, conn->orig_prot);
	if (sk->sk_socket && conn->orig_ops)
		WRITE_ONCE(sk->sk_socket->ops, conn->orig_ops);
	stream_sock_wake(sk);

	cancel_work_sync(&conn->work);
	stream_notify_close(conn);

	atomic64_dec(&stat_conns_active);
	stream_conn_put(conn);
	return true;
}

static void stream_tcp_close(struct sock *sk, long timeout)
{
	struct stream_conn *conn = NULL;
	struct proto *orig_prot = sk->sk_prot_creator;

	rcu_read_lock();
	conn = stream_conn_lookup_rcu(sk);
	if (conn && stream_conn_get_unless_zero(conn))
		orig_prot = conn->orig_prot;
	else
		conn = NULL;
	rcu_read_unlock();

	if (conn) {
		stream_conn_detach(conn);
		stream_conn_put(conn);
	}

	if (!orig_prot || orig_prot->close == stream_tcp_close)
		orig_prot = sk->sk_prot_creator;
	if (orig_prot && orig_prot->close &&
	    orig_prot->close != stream_tcp_close)
		orig_prot->close(sk, timeout);
}

static struct proto *stream_get_override_prot(struct sock *sk)
{
	unsigned long flags;

	if (sk->sk_prot->sendmsg != tcp_sendmsg)
		return NULL;

	if (sk->sk_family == AF_INET) {
		if (unlikely(!READ_ONCE(stream_tcp_prot_ready))) {
			spin_lock_irqsave(&prot_init_lock, flags);
			if (!stream_tcp_prot_ready) {
				stream_tcp_prot = *sk->sk_prot;
				stream_tcp_prot.sendmsg = stream_tcp_sendmsg;
				stream_tcp_prot.recvmsg = stream_tcp_recvmsg;
				stream_tcp_prot.close = stream_tcp_close;
				smp_store_release(&stream_tcp_prot_ready, true);
			}
			spin_unlock_irqrestore(&prot_init_lock, flags);
		}
		return &stream_tcp_prot;
	}

	if (sk->sk_family == AF_INET6) {
		if (unlikely(!READ_ONCE(stream_tcpv6_prot_ready))) {
			spin_lock_irqsave(&prot_init_lock, flags);
			if (!stream_tcpv6_prot_ready) {
				stream_tcpv6_prot = *sk->sk_prot;
				stream_tcpv6_prot.sendmsg = stream_tcp_sendmsg;
				stream_tcpv6_prot.recvmsg = stream_tcp_recvmsg;
				stream_tcpv6_prot.close = stream_tcp_close;
				smp_store_release(&stream_tcpv6_prot_ready, true);
			}
			spin_unlock_irqrestore(&prot_init_lock, flags);
		}
		return &stream_tcpv6_prot;
	}

	return NULL;
}

static int stream_accept_ret_handler(struct kretprobe_instance *ri,
				     struct pt_regs *regs)
{
	struct sock *newsk = (struct sock *)regs_return_value(regs);
	struct aegean_point *pt;
	struct stream_conn *conn;
	struct proto *new_prot;
	const struct proto_ops *new_ops;
	unsigned long flags;
	u16 local_port;

	if (!newsk || IS_ERR(newsk))
		return 0;

	if (newsk->sk_family != AF_INET && newsk->sk_family != AF_INET6)
		return 0;

	local_port = inet_sk(newsk)->inet_num;
	if (!local_port)
		return 0;

	rcu_read_lock();
	pt = stream_port_lookup_rcu(local_port);
	if (!pt) {
		rcu_read_unlock();
		return 0;
	}

	new_prot = stream_get_override_prot(newsk);
	if (!new_prot) {
		rcu_read_unlock();
		return 0;
	}
	new_ops = stream_get_override_ops(newsk);

	conn = kzalloc(sizeof(*conn), GFP_ATOMIC);
	if (!conn) {
		rcu_read_unlock();
		return 0;
	}

	refcount_set(&conn->refcnt, 1);
	spin_lock_init(&conn->lock);
	INIT_LIST_HEAD(&conn->list);
	INIT_WORK(&conn->work, stream_conn_worker);

	sock_hold(newsk);
	conn->sk = newsk;
	conn->pt = pt;
	conn->port = local_port;
	conn->orig_prot = newsk->sk_prot;
	conn->orig_ops = newsk->sk_socket ? newsk->sk_socket->ops : NULL;
	conn->sctx.conn_id = (u64)atomic64_inc_return(&stream_conn_id_seq);
	conn->sctx.netns_inum = sock_net(newsk)->ns.inum;

	spin_lock_irqsave(&conn_table_lock, flags);
	if (unlikely(stream_conn_lookup_rcu(newsk))) {
		spin_unlock_irqrestore(&conn_table_lock, flags);
		rcu_read_unlock();
		sock_put(newsk);
		kfree(conn);
		return 0;
	}

	write_lock(&newsk->sk_callback_lock);
	conn->orig_data_ready = newsk->sk_data_ready;
	hash_add_rcu(conn_htable, &conn->hnode, (unsigned long)newsk);
	list_add_tail(&conn->list, &conn_all_list);
	newsk->sk_data_ready = stream_sk_data_ready;
	WRITE_ONCE(newsk->sk_prot, new_prot);
	if (newsk->sk_socket && new_ops)
		WRITE_ONCE(newsk->sk_socket->ops, new_ops);
	write_unlock(&newsk->sk_callback_lock);

	spin_unlock_irqrestore(&conn_table_lock, flags);
	rcu_read_unlock();

	atomic64_inc(&stat_conns_attached);
	atomic64_inc(&stat_conns_active);

	if (!skb_queue_empty_lockless(&newsk->sk_receive_queue))
		stream_conn_queue_work(conn);
	return 0;
}

static struct kretprobe stream_accept_krp = {
	.kp.symbol_name = "inet_csk_accept",
	.handler        = stream_accept_ret_handler,
	.maxactive      = 64,
};

static void stream_detach_conns_for_port(u16 port)
{
	for (;;) {
		struct stream_conn *target = NULL;
		struct stream_conn *c;
		unsigned long flags;

		spin_lock_irqsave(&conn_table_lock, flags);
		list_for_each_entry(c, &conn_all_list, list) {
			if (c->port == port && stream_conn_get_unless_zero(c)) {
				target = c;
				break;
			}
		}
		spin_unlock_irqrestore(&conn_table_lock, flags);

		if (!target)
			break;

		stream_conn_detach(target);
		stream_conn_put(target);
	}
}

static int stream_backend_attach(struct aegean_point *pt,
				 const struct aegean_desc *desc)
{
	const struct kflex_stream_target *tgt = desc->target;
	const struct kflex_stream_ops *ops = desc->ops;
	struct stream_port_entry *pe;
	int err = 0;

	if (!tgt || tgt->port == 0 || !ops || !ops->on_rx)
		return -EINVAL;

	mutex_lock(&stream_ctrl_mutex);

	list_for_each_entry(pe, &port_list, list) {
		if (pe->port == tgt->port) {
			mutex_unlock(&stream_ctrl_mutex);
			return -EADDRINUSE;
		}
	}

	pe = kzalloc(sizeof(*pe), GFP_KERNEL);
	if (!pe) {
		mutex_unlock(&stream_ctrl_mutex);
		return -ENOMEM;
	}

	if (accept_probe_users == 0) {
		memset(&stream_accept_krp, 0, sizeof(stream_accept_krp));
		stream_accept_krp.kp.symbol_name = "inet_csk_accept";
		stream_accept_krp.handler = stream_accept_ret_handler;
		stream_accept_krp.maxactive = 64;
		err = register_kretprobe(&stream_accept_krp);
		if (err) {
			kfree(pe);
			mutex_unlock(&stream_ctrl_mutex);
			pr_err("register_kretprobe(inet_csk_accept) failed: %d\n",
			       err);
			return err;
		}
	}
	accept_probe_users++;

	pe->port = tgt->port;
	pe->pt = pt;
	list_add_tail_rcu(&pe->list, &port_list);
	aegean_point_set_priv(pt, pe);

	mutex_unlock(&stream_ctrl_mutex);
	pr_info("attached to TCP port %u\n", tgt->port);
	aegean_rt_log("stream", "attached TCP port %u", tgt->port);
	return 0;
}

static void stream_backend_detach(struct aegean_point *pt)
{
	struct stream_port_entry *pe = aegean_point_get_priv(pt);
	u16 port;

	if (!pe)
		return;

	mutex_lock(&stream_ctrl_mutex);
	port = pe->port;
	list_del_rcu(&pe->list);
	aegean_point_set_priv(pt, NULL);

	accept_probe_users--;
	if (accept_probe_users == 0)
		unregister_kretprobe(&stream_accept_krp);
	mutex_unlock(&stream_ctrl_mutex);

	synchronize_rcu();
	stream_detach_conns_for_port(port);
	kfree_rcu(pe, rcu);

	pr_info("detached from TCP port %u\n", port);
	aegean_rt_log("stream", "detached TCP port %u", port);
}

static bool stream_backend_matches(const struct aegean_point *pt,
				   const struct aegean_desc *desc)
{
	const struct stream_port_entry *pe = aegean_point_get_priv(pt);
	const struct kflex_stream_target *tgt = desc->target;

	return pe && tgt && pe->port == tgt->port;
}

static void stream_backend_dump(struct seq_file *m)
{
	seq_printf(m,
		   "  attached_total=%lld active_conns=%lld fast_replies=%lld passthroughs=%lld\n",
		   atomic64_read(&stat_conns_attached),
		   atomic64_read(&stat_conns_active),
		   atomic64_read(&stat_fast_replies),
		   atomic64_read(&stat_passthroughs));
}

static const struct aegean_backend stream_backend = {
	.owner   = THIS_MODULE,
	.type    = KFLEX_HOOK_SOCK_STREAM,
	.name    = "kflex_stream",
	.attach  = stream_backend_attach,
	.detach  = stream_backend_detach,
	.matches = stream_backend_matches,
	.dump    = stream_backend_dump,
};

static int __init stream_hook_init(void)
{
	int cpu, err;

	stream_wq = alloc_workqueue("kflex_stream", WQ_HIGHPRI | WQ_PERCPU, 0);
	if (!stream_wq)
		return -ENOMEM;

	stream_rx_peek_bufs = alloc_percpu(u8 *);
	if (!stream_rx_peek_bufs) {
		destroy_workqueue(stream_wq);
		stream_wq = NULL;
		return -ENOMEM;
	}

	for_each_possible_cpu(cpu) {
		u8 *buf = kmalloc_node(KFLEX_STREAM_PEEK_MAX, GFP_KERNEL,
				       cpu_to_node(cpu));
		if (!buf) {
			err = -ENOMEM;
			goto err_oom;
		}
		*per_cpu_ptr(stream_rx_peek_bufs, cpu) = buf;
	}

	err = aegean_backend_register(&stream_backend);
	if (err)
		goto err_oom;

	pr_info("loaded plaintext TCP stream hook\n");
	return 0;

err_oom:
	for_each_possible_cpu(cpu) {
		u8 *buf = *per_cpu_ptr(stream_rx_peek_bufs, cpu);

		kfree(buf);
		*per_cpu_ptr(stream_rx_peek_bufs, cpu) = NULL;
	}
	free_percpu(stream_rx_peek_bufs);
	stream_rx_peek_bufs = NULL;
	destroy_workqueue(stream_wq);
	stream_wq = NULL;
	return err;
}

static void __exit stream_hook_exit(void)
{
	int cpu;

	aegean_backend_unregister(KFLEX_HOOK_SOCK_STREAM);

	for (;;) {
		struct stream_conn *target = NULL;
		unsigned long flags;

		spin_lock_irqsave(&conn_table_lock, flags);
		if (!list_empty(&conn_all_list)) {
			target = list_first_entry(&conn_all_list,
						  struct stream_conn, list);
			if (!stream_conn_get_unless_zero(target))
				target = NULL;
		}
		spin_unlock_irqrestore(&conn_table_lock, flags);

		if (!target)
			break;

		stream_conn_detach(target);
		stream_conn_put(target);
	}

	if (stream_wq) {
		flush_workqueue(stream_wq);
		destroy_workqueue(stream_wq);
		stream_wq = NULL;
	}

	rcu_barrier();

	if (stream_rx_peek_bufs) {
		for_each_possible_cpu(cpu)
			kfree(*per_cpu_ptr(stream_rx_peek_bufs, cpu));
		free_percpu(stream_rx_peek_bufs);
		stream_rx_peek_bufs = NULL;
	}

	pr_info("unloaded\n");
}

module_init(stream_hook_init);
module_exit(stream_hook_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("KFlex plaintext TCP stream hook for Minimal Aegean Runtime");
