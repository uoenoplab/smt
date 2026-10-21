/* SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+ */

/* SMT definitions homa_impl.h needs. */

#ifndef _SMT_PLUMBING_IMPL_H
#define _SMT_PLUMBING_IMPL_H

/* Record framing around the data, the same for AES-GCM-128 and -256
 * (smt_impl.h checks these against <net/tls.h>):
 *   TLS 1.2: 5-byte header, 8-byte explicit nonce | data | 16-byte tag
 *   TLS 1.3: 5-byte header | data, content type (encrypted) | 16-byte tag
 * An RPC's values are in smt_rpc's rec_pre and rec_post; these are the
 * largest of each.
 */
#define SMT_RECORD_PRE_MAX 13
#define SMT_RECORD_POST_MAX 17

/* Most packets in one record (homa_copy_to_user decrypts a record from at
 * most MAX_SKBS packets).
 */
#define SMT_MAX_RECORD_SEGS 20

/* Most bytes in a record of several segments: the data of a GSO packet with
 * the max_gso_size of smt-apps/util (10000). A longer record leaves later,
 * because all of it is sealed first. Both ends must use the same value.
 */
#define SMT_RECORD_BYTES 8704

/* Whether a DATA packet with @data_len bytes of data holds the whole
 * message of @msg_len bytes: an SMT packet also carries its record's
 * header and trailer.
 */
#ifdef CONFIG_SMT
#define SMT_WHOLE_MSG(data_len, msg_len) ((data_len) >= (msg_len))
#else
#define SMT_WHOLE_MSG(data_len, msg_len) ((data_len) == (msg_len))
#endif

/* Whether to transmit each record of a message once it is sealed, scheduled
 * data too. Homa itself leaves scheduled data to the SoftIRQ threads that
 * receive the grants, which doesn't overlap encryption with transmission.
 */
#if defined(CONFIG_SMT) && defined(CONFIG_SMT_TX_PIPELINE)
#define SMT_TX_PIPELINE(rpc) is_smt_rpc(rpc)
#else
#define SMT_TX_PIPELINE(rpc) false
#endif

/* Where an incoming DATA packet's data goes in the message: @start to @end,
 * in the record that ends at @record_end. A record's data starts at a
 * multiple of smt_rpc's rec_data.
 */
struct smt_rx_logical_info {
	int start;
	int end;
	int record_end;
};

#define SMT_RX_INFO(skb) ((struct smt_rx_logical_info *)(skb)->cb)

#endif /* _SMT_PLUMBING_IMPL_H */
