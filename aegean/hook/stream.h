/* SPDX-License-Identifier: GPL-2.0 */
/*
 * KFlex TCP stream hook contract for Minimal Aegean Runtime.
 *
 * Hook backend type KFLEX_HOOK_SOCK_STREAM intercepts plaintext TCP on a
 * host-order port. Policy modules attach with aegean_attach():
 *   desc.type   = KFLEX_HOOK_SOCK_STREAM
 *   desc.target = &struct kflex_stream_target
 *   desc.ops    = &struct kflex_stream_ops
 *
 * on_rx / on_tx / on_close run under rcu_read_lock() and must not sleep.
 * Peek buffers are valid only for the duration of the callback.
 */
#ifndef _KFLEX_STREAM_H_
#define _KFLEX_STREAM_H_

#include <linux/types.h>

#define KFLEX_HOOK_SOCK_STREAM		2U
#define KFLEX_STREAM_PEEK_MAX		8192U

enum kflex_stream_act {
	KFLEX_STREAM_NEED_MORE = 0,	/* Partial frame; wait for more bytes */
	KFLEX_STREAM_PASSTHROUGH = 1,	/* Pass to userspace */
	KFLEX_STREAM_CONSUME_REPLY = 2,	/* Consume consume_len bytes and reply */
	KFLEX_STREAM_CONSUME_SILENT = 3,/* Consume consume_len bytes, no reply */
};

struct kflex_stream_verdict {
	size_t      consume_len;
	const void *reply_buf;		/* Copied by the hook; per-CPU scratch is OK */
	size_t      reply_len;
};

struct kflex_stream_ctx {
	u64   conn_id;
	void *conn_priv;
	u32   netns_inum;
};

struct kflex_stream_target {
	u16 port;			/* Host byte order, non-zero */
};

typedef enum kflex_stream_act (*kflex_stream_rx_fn)(
	struct kflex_stream_ctx *sctx,
	const u8 *buf, size_t len,
	struct kflex_stream_verdict *verdict,
	void *priv);

typedef void (*kflex_stream_tx_fn)(
	struct kflex_stream_ctx *sctx,
	const u8 *buf, size_t len,
	void *priv);

typedef void (*kflex_stream_close_fn)(
	struct kflex_stream_ctx *sctx,
	void *priv);

struct kflex_stream_ops {
	kflex_stream_rx_fn    on_rx;
	kflex_stream_tx_fn    on_tx;
	kflex_stream_close_fn on_close;
};

#endif /* _KFLEX_STREAM_H_ */
