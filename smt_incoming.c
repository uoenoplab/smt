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

int smt_rpc_alloc_server_sock_lock(struct homa_sock *hsk, struct homa_rpc *rpc)
{
	return smt_rpc_ctx_init(hsk, rpc);
}
