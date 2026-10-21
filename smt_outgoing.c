// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+

/* SMT transmit path. An SMT message is a sequence of TLS records. Homa cuts
 * it into segments, each with an homa_data_hdr of its own in clear, whose
 * offset counts message bytes only. The segments of a record are:
 *
 *   first:  homa_data_hdr, smt_h (TLS record header, plus the explicit nonce
 *           in TLS 1.2), data
 *   others: homa_data_hdr, data
 *
 * and the trailer (TLS 1.3's content type, then the tag) ends the last one.
 * smt_seg_index and smt_seg_start define which data each segment holds; the
 * receiver uses them too. Segments and records don't depend on how many
 * segments a GSO packet holds, so a packet can start and end at any segment.
 * The records are laid out in rpc->msgout.frags when the message is copied in
 * from user space, and encrypted there around the homa_data_hdrs, so a
 * retransmitted segment carries the same ciphertext as the original.
 */

#include <linux/unaligned.h>
#include <net/tls.h>

#include "smt_impl.h"

#include "homa_tx_pool.h"

/* smt_rpc_init_rec_seq leaves 16 bits to count a message's records. */
static_assert(DIV_ROUND_UP(HOMA_MAX_MESSAGE_LENGTH,
			   HOMA_MIN_SEG_DATA - SMT_RECORD_PRE_MAX -
			   SMT_RECORD_POST_MAX) < 1 << 16);

/* Offset within rpc->msgout.frags of segment @index's homa_data_hdr, or of
 * the end of the frags just after the last segment.
 */
static int smt_tx_seg_pos(struct homa_rpc *rpc, int index)
{
	const struct smt_rpc *s = SMT_RPC(rpc);
	int stride = sizeof(struct homa_data_hdr) + s->smt_max_pkt_data;
	int length = rpc->msgout.length;

	if (index > smt_seg_index(s, length, length - 1))
		return rpc->msgout.frag_bytes;

	/* A last segment with only one byte of data and the trailer can start
	 * early (see smt_seg_index).
	 */
	return min(index * stride, rpc->msgout.frag_bytes - s->rec_post - 1 -
		   (int)sizeof(struct homa_data_hdr));
}

/**
 * smt_tx_seg_data() - Return the value of rpc->msgout.max_seg_data for an SMT
 * message: the bytes of a record in a full segment.
 * @rpc:           RPC whose outgoing message is being initialized.
 * @max_seg_data:  The value that the route's MTU allows.
 * Return: See above. 0 if the MTU has become too small for the layout of the
 *         RPC's records.
 */
int smt_tx_seg_data(struct homa_rpc *rpc, int max_seg_data)
{
	int seg_data = SMT_RPC(rpc)->smt_max_pkt_data;

	return max_seg_data < seg_data ? 0 : seg_data;
}

/**
 * smt_tx_frag_bytes() - Return the number of bytes needed in
 * rpc->msgout.frags to hold an SMT message.
 * @rpc:  RPC whose outgoing message is to be laid out. homa_message_out_init
 *        must have been invoked.
 */
int smt_tx_frag_bytes(struct homa_rpc *rpc)
{
	const struct smt_rpc *s = SMT_RPC(rpc);
	int length = rpc->msgout.length;
	int segs = smt_seg_index(s, length, length - 1) + 1;

	return length + segs * (int)sizeof(struct homa_data_hdr) +
	       DIV_ROUND_UP(length, s->rec_data) * (s->rec_pre + s->rec_post);
}

/* Write smt_h of record @rec, which holds @len message bytes. */
static void smt_tx_rec_hdr(struct homa_rpc *rpc, u32 rec, int len, u8 *smt_h)
{
	/* The length counts everything after the header. */
	int tls_len = SMT_RPC(rpc)->rec_pre + len + SMT_RPC(rpc)->rec_post -
		      TLS_HEADER_SIZE;

	smt_h[0] = 0x17;
	smt_h[1] = 0x03;
	smt_h[2] = 0x03;
	put_unaligned_be16(tls_len, smt_h + 3);
	/* TLS 1.2's explicit nonce is the record's sequence number. */
	if (smt_rpc_tls13(rpc))
		return;
#ifdef CONFIG_SMT_NOCRYPTO
	memset(smt_h + TLS_HEADER_SIZE, 0xff, TLS_CIPHER_AES_GCM_128_IV_SIZE);
#else
	put_unaligned_be64(get_unaligned_be64(smt_rpc_tx_rec_seq(rpc)) + rec,
			   smt_h + TLS_HEADER_SIZE);
#endif
}

/**
 * smt_tx_fill() - Copy the data of one record in from user space, laying the
 * record out in rpc->msgout.frags, and seal it. The RPC must not be locked.
 * @rpc:     RPC whose outgoing message is being filled.
 * @filler:  Positioned just after the homa_data_hdr of the record's first
 *           segment.
 * @iter:    Message data in user space.
 * @len:     Message bytes in the record.
 * @h:       The homa_data_hdr of the first segment; modified (only its
 *           offset) to make those of the others.
 * Return:   Zero for success, otherwise a negative errno.
 */
int smt_tx_fill(struct homa_rpc *rpc, struct homa_frag_filler *filler,
		struct iov_iter *iter, int len, struct homa_data_hdr *h)
{
	const struct smt_rpc *s = SMT_RPC(rpc);
	u8 smt_h[SMT_RECORD_PRE_MAX], trailer[SMT_RECORD_POST_MAX];
	int rec_offset = ntohl(h->offset);
	u32 rec = rec_offset / s->rec_data;
	struct homa_frag_filler pos;
	int start, end, seg, err;

#ifdef CONFIG_SMT_NOCRYPTO
	memset(trailer, 0xff, sizeof(trailer));
#else
	/* Encryption overwrites the tag. */
	memset(trailer, 0, sizeof(trailer));
#endif
	/* TLS 1.3: the content type (application data) ends the plaintext. */
	if (smt_rpc_tls13(rpc))
		trailer[0] = 0x17;

	smt_tx_rec_hdr(rpc, rec, len, smt_h);
	err = homa_copy_to_frags(filler, smt_h, s->rec_pre);
	if (unlikely(err))
		return err;
	pos = *filler;

	/* The segments of a record are those of a message of @len bytes. */
	for (start = 0, seg = 1; start < len; start = end, seg++) {
		if (start) {
			h->offset = htonl(rec_offset + start);
			err = homa_copy_to_frags(filler, h, sizeof(*h));
			if (unlikely(err))
				return err;
		}
		end = smt_seg_start(s, len, seg);
		err = homa_copy_iter_to_frags(filler, iter, end - start);
		if (unlikely(err))
			return err;
	}
	err = homa_copy_to_frags(filler, trailer, s->rec_post);
	if (unlikely(err) || SMT_RPC(rpc)->ctx->tx_conf != SMT_SW)
		return err;
	return smt_sw_encrypt(rpc, rec, &pos, len);
}

/**
 * smt_tx_skb_range() - Find the segments to transmit in one packet: the one
 * holding a given offset and those after it, up to the one holding the last
 * byte wanted (for new data, the end of its record), the last one sealed, or
 * as many as a GSO packet holds. As in homa_tx_skb_alloc, a segment that
 * isn't full gets a packet of its own.
 * @rpc:     RPC whose message is being transmitted.
 * @offset:  Offset within the message that the packet must contain;
 *           modified to hold the offset of the first segment's first byte.
 * @end:     Offset just after the last byte wanted; modified to hold the
 *           offset just after the last segment's last byte.
 * @bytes:   Modified to hold the number of bytes of rpc->msgout.frags that
 *           make up the segments, without the first homa_data_hdr.
 * @segs:    Modified to hold the number of segments.
 * Return:   Offset within rpc->msgout.frags of the first segment, after its
 *           homa_data_hdr.
 */
int smt_tx_skb_range(struct homa_rpc *rpc, u32 *offset, u32 *end,
		     int *bytes, u64 *segs)
{
	const struct smt_rpc *s = SMT_RPC(rpc);
	int stride = sizeof(struct homa_data_hdr) + s->smt_max_pkt_data;
	int length = rpc->msgout.length;
	int first, n, pos;
	u32 last;

	/* Only records that smt_tx_fill has sealed (pairs with the
	 * smp_store_release in homa_tx_copy_from_user); the caller makes sure
	 * that the first segment is.
	 */
	last = max(*end, *offset + 1);
	/* New data leaves in whole records, even past the last grant: the
	 * receiver can't use a part of one.
	 */
	if (*offset >= rpc->msgout.next_xmit_offset)
		last = roundup(last, s->rec_data);
	last = min_t(u32, last,
		     smp_load_acquire(&rpc->msgout.copied_from_user)) - 1;
	first = smt_seg_index(s, length, *offset);
	n = min(smt_seg_index(s, length, last) - first + 1,
		rpc->msgout.max_gso_segs);

	/* Only a message's last two segments can be short. */
	pos = smt_tx_seg_pos(rpc, first);
	while (n > 1 && smt_tx_seg_pos(rpc, first + n) != pos + n * stride)
		n--;

	pos += sizeof(struct homa_data_hdr);
	*bytes = smt_tx_seg_pos(rpc, first + n) - pos;
	*segs = n;
	*offset = smt_seg_start(s, length, first);
	*end = smt_seg_start(s, length, first + n);
	return pos;
}

/**
 * smt_tx_skb_end() - Return the offset within the message just after a
 * packet's data.
 * @rpc:     RPC whose message the packet carries.
 * @offset:  Offset within the message of the packet's first byte.
 * @segs:    Number of segments in the packet.
 */
u32 smt_tx_skb_end(struct homa_rpc *rpc, u32 offset, int segs)
{
	const struct smt_rpc *s = SMT_RPC(rpc);
	int length = rpc->msgout.length;

	return smt_seg_start(s, length, smt_seg_index(s, length, offset) + segs);
}
