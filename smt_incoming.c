// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+

#include "smt_impl.h"

#include "homa_peer.h"

/**
 * smt_calc_rx_logical_info() - Find where a DATA packet's data goes.
 * @rpc:  RPC receiving the packet; its msgin must have been initialized.
 * @skb:  The packet.
 * Return: The packet's place in the message; its start is the message's
 *         length if the packet isn't a whole segment of the message (e.g. if
 *         the sender's MTU differs), for homa_add_packet to drop it.
 */
struct smt_rx_logical_info smt_calc_rx_logical_info(struct homa_rpc *rpc,
						    struct sk_buff *skb)
{
	struct homa_data_hdr *h = homa_header(skb);
	const struct smt_rpc *s = SMT_RPC(rpc);
	struct smt_rx_logical_info info;
	int length = rpc->msgin.length;
	u32 offset = ntohl(h->offset);
	int index, bytes;

	if (unlikely(offset >= length))
		goto bad;
	index = smt_seg_index(s, length, offset);
	info.start = offset;
	info.end = smt_seg_start(s, length, index + 1);
	info.record_end = min_t(int, length, (index / s->rec_segs + 1) *
				s->rec_data);
	bytes = info.end - info.start;
	if (index % s->rec_segs == 0)
		bytes += s->rec_pre;
	if (info.end == info.record_end)
		bytes += s->rec_post;
	if (likely(info.start == smt_seg_start(s, length, index) &&
		   homa_data_len(skb) == bytes))
		return info;

bad:
	info.start = length;
	info.end = length;
	info.record_end = length;
	return info;
}

/**
 * smt_record_complete() - Return whether all packets of the next record to
 * decrypt have arrived.
 * @rpc:  RPC receiving the record. Must be locked.
 */
bool smt_record_complete(struct homa_rpc *rpc)
{
	struct sk_buff *skb = skb_peek(&rpc->msgin.packets);
	struct homa_gap *gap;

	if (!skb || SMT_RX_INFO(skb)->start != SMT_RPC(rpc)->decrypt_offset ||
	    rpc->msgin.recv_end < SMT_RX_INFO(skb)->record_end)
		return false;
	gap = list_first_entry_or_null(&rpc->msgin.gaps, struct homa_gap,
				       links);
	return !gap || gap->start >= SMT_RX_INFO(skb)->record_end;
}

#ifndef CONFIG_SMT_NO_REPLAY_GUARD
/* Whether @rpc's request can't be new: its message number is older than the
 * window or was authenticated already. Counts the reason.
 */
static bool smt_replay_seen(struct homa_rpc *rpc)
{
	struct smt_replay_window *w = SMT_RPC(rpc)->ctx->replay;
	u64 m = rpc->id >> 1;
	bool seen = false;

	spin_lock_bh(&w->lock);
	if (m <= w->top) {
		if (w->top - m >= SMT_REPLAY_WINDOW) {
			INC_METRIC(smt_replay_too_old, 1);
			seen = true;
		} else if (test_bit(m % SMT_REPLAY_WINDOW, w->seen)) {
			INC_METRIC(smt_replay_drops, 1);
			seen = true;
		}
	}
	spin_unlock_bh(&w->lock);
	return seen;
}

/**
 * smt_replay_accept() - Record that the request of server RPC @rpc has been
 * authenticated (its first record decrypted), so a replay of it is dropped
 * by smt_rpc_alloc_server_sock_lock. Unauthenticated packets never move the
 * window. Called with the RPC unlocked, so the RPC may already have ended
 * and been unhashed; a replay arriving in that gap gets through.
 * @rpc:  Server RPC whose first record has just been decrypted.
 */
void smt_replay_accept(struct homa_rpc *rpc)
{
	struct smt_replay_window *w = SMT_RPC(rpc)->ctx->replay;
	u64 m = rpc->id >> 1;

	spin_lock_bh(&w->lock);
	if (m > w->top) {
		u64 skipped = m - w->top - 1;

		if (skipped >= SMT_REPLAY_WINDOW) {
			bitmap_zero(w->seen, SMT_REPLAY_WINDOW);
		} else {
			/* Clear the slots of the numbers skipped over. */
			u32 start = (w->top + 1) % SMT_REPLAY_WINDOW;
			u32 n = min_t(u64, skipped, SMT_REPLAY_WINDOW - start);

			bitmap_clear(w->seen, start, n);
			bitmap_clear(w->seen, 0, skipped - n);
		}
		w->top = m;
	} else if (w->top - m >= SMT_REPLAY_WINDOW) {
		/* Too old to record; a replay of it is too old as well. */
		goto out;
	}
	__set_bit(m % SMT_REPLAY_WINDOW, w->seen);
out:
	spin_unlock_bh(&w->lock);
}
#endif

int smt_rpc_alloc_server_sock_lock(struct homa_sock *hsk, struct homa_rpc *rpc)
{
	int err;

	err = smt_rpc_ctx_init(hsk, rpc);
#ifndef CONFIG_SMT_NO_REPLAY_GUARD
	if (!err && is_smt_rpc(rpc) && smt_replay_seen(rpc)) {
		smt_rpc_release(rpc);
		err = -EALREADY;
	}
#endif
	return err;
}
