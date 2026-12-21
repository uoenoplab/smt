// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+

#include "smt_impl.h"

#include "homa_peer.h"

/* Message bytes in a GSO packet that nothing segmented (see
 * homa_gso_interleaved), as over veth or netkit from a sender on this host.
 * Its records follow each other from the start of its payload; all but the
 * last are full and take rec_segs segments. A length of -1 makes
 * homa_add_packet drop the packet: the copy without decryption takes one
 * record per segment.
 */
static struct smt_rx_logical_info smt_calc_rx_gso_info(struct homa_rpc *rpc,
							struct sk_buff *skb)
{
	int wire = skb->len - skb_transport_offset(skb) - SMT_SW_SGVEC_OFFSET;
	struct smt_rx_logical_info info = {};
	int full, last;

	info.start = smt_gso_offset(skb);
	if (IS_ENABLED(CONFIG_SMT_NOCRYPTO) || unlikely(wire <= 0)) {
		info.length = -1;
		return info;
	}
	full = smt_rx_full_rec_wire(rpc, skb, wire);
	last = wire - (DIV_ROUND_UP(wire, full) - 1) * full;
	info.length = (wire - last) / full * smt_rx_rec_data_len(rpc, full) +
		      smt_rx_rec_data_len(rpc, last);
	info.end = info.start + info.length;
	info.record_data_offset = info.start;
	info.record_data_len = info.length;
	return info;
}

struct smt_rx_logical_info smt_calc_rx_logical_info(struct homa_rpc *rpc,
						    struct sk_buff *skb)
{
	struct smt_rx_logical_info info;
	u16 seg = smt_logical_ip_id(skb);
	u32 rec_offset = smt_gso_offset(skb);
	u32 rec_segs = smt_rx_rec_segs(skb);

	if (unlikely(homa_gso_interleaved(skb)))
		return smt_calc_rx_gso_info(rpc, skb);

	/* All records of a GSO packet but its last are full. With no (or an
	 * impossible) rec_segs the GSO packet is one record.
	 */
	if (rec_segs && rec_segs <= SMT_MAX_RECORD_SEGS) {
		rec_offset += seg / rec_segs *
			      (rec_segs * SMT_SEG_DATA(SMT_RPC(rpc)->smt_max_pkt_data) -
			       SMT_RPC(rpc)->rec_pre - SMT_RPC(rpc)->rec_post);
		seg %= rec_segs;
	}
	info.start = smt_logical_offset(rpc, seg, rec_offset);
	info.length = smt_logical_data_bytes(rpc, skb, seg);
	info.end = info.start + info.length;

	if (seg != 0)
		goto out;

	u8 *smt_header;
	int record_len;

	info.record_data_offset = info.start;

	if (skb->len - skb_transport_offset(skb) < sizeof(struct homa_data_hdr) -
	    sizeof(struct homa_seg_hdr) + SMT_RPC(rpc)->rec_pre) {
		goto out;
	}

	smt_header = skb_transport_header(skb)
		+ sizeof(struct homa_data_hdr) - sizeof(struct homa_seg_hdr);

	/* Validate TLS record header */
	if ((smt_header[0] != 0x17) || (smt_header[1] != 0x03) ||
		(smt_header[2] != 0x03)) {
		goto out;
	}

	record_len = (smt_header[3] << 8) | (smt_header[4] & 0xff);
	if (record_len <= 0) {
		goto out;
	}

	/* record_len counts everything after the header. */
	info.record_data_len = smt_rx_rec_data_len(rpc, record_len +
						   TLS_HEADER_SIZE);
	return info;

out:
	info.record_data_offset = -1;
	info.record_data_len = -1;
	return info;
}

/**
 * smt_next_record() - Check whether the next record to decrypt has arrived.
 * @rpc:     RPC that receives the message; must be locked.
 * Return:   Information about the first packet in rpc->msgin.packets if that
 *           packet and those after it hold the whole record, or NULL.
 */
struct smt_rx_logical_info *smt_next_record(struct homa_rpc *rpc)
{
	struct sk_buff *skb = skb_peek(&rpc->msgin.packets);
	struct smt_rx_logical_info *info;
	struct homa_gap *gap;
	int end;

	if (!skb)
		return NULL;
	info = SMT_RX_INFO(skb);
	if (info->record_data_offset == -1 ||
	    info->record_data_offset != SMT_RPC(rpc)->decrypt_offset)
		return NULL;
	end = info->record_data_offset + info->record_data_len;
	gap = list_first_entry_or_null(&rpc->msgin.gaps, struct homa_gap,
				       links);
	if (rpc->msgin.recv_end < end || (gap && gap->start < end))
		return NULL;
	return info;
}

int smt_data_offset(struct homa_rpc *rpc, struct sk_buff *skb)
{
	int offset = SMT_SW_SGVEC_OFFSET + SMT_SEG_HDR;

	/* Only a record's first packet has a record_data_offset (see
	 * smt_calc_rx_logical_info); cb is hot, the IP header often isn't.
	 */
	if (SMT_RX_INFO(skb)->record_data_offset != -1)
		offset += SMT_RPC(rpc)->rec_pre;
	return offset;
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
