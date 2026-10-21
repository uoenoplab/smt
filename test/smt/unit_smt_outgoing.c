// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+

#include "homa_impl.h"
#include "homa_rpc.h"
#include "homa_sock.h"
#include "smt_impl.h"
#define KSELFTEST_NOT_MAIN 1
#include "kselftest_harness.h"
#include "ccutils.h"
#include "mock.h"
#include "utils.h"

FIXTURE(smt_outgoing) {
	struct homa homa;
	struct homa_net *hnet;
	struct homa_sock hsk;
	struct in6_addr client_ip[1];
	struct in6_addr server_ip[1];
	int server_port;
};
FIXTURE_SETUP(smt_outgoing)
{
	struct smt_aes_gcm_128_info info = {};
	int i;

	mock_ipv6 = false;
	homa_init(&self->homa);
	smt_load(&self->homa);
	self->hnet = mock_hnet(0, &self->homa);
	mock_sock_init(&self->hsk, self->hnet, 0);
	self->client_ip[0] = unit_get_in_addr("196.168.0.1");
	self->server_ip[0] = unit_get_in_addr("1.2.3.4");
	self->server_port = 99;
	info.smt.peer_addr = self->server_ip[0].s6_addr32[3];
	info.smt.peer_port = htons(self->server_port);
	info.aes_gcm_128.info.version = TLS_1_2_VERSION;
	info.aes_gcm_128.info.cipher_type = TLS_CIPHER_AES_GCM_128;
	for (i = TLS_TX; i <= TLS_RX; i++)
		EXPECT_EQ(0, smt_setsockopt(&self->hsk.sock, SOL_TLS, i,
					    KERNEL_SOCKPTR(&info),
					    sizeof(info)));
	unit_log_clear();
}
FIXTURE_TEARDOWN(smt_outgoing)
{
	homa_net_destroy(self->hnet);
	homa_destroy(&self->homa);
	/* The socket's keys go in homa_sock_destruct, before the unload. */
	mock_sock_release(&self->hsk.sock);
	smt_unload();
	unit_teardown();
}

TEST_F(smt_outgoing, smt_rpc_init_rec_seq__both_ends_agree)
{
	struct homa_rpc client = {.id = 1000}, server = {.id = 1001};
	u8 ctx[8], srx[8], stx[8], crx[8];

	smt_rpc_init_rec_seq(&client, true, ctx);
	smt_rpc_init_rec_seq(&server, false, srx);
	smt_rpc_init_rec_seq(&server, true, stx);
	smt_rpc_init_rec_seq(&client, false, crx);
	EXPECT_EQ(500ULL << 17, get_unaligned_be64(ctx));
	EXPECT_EQ(get_unaligned_be64(ctx), get_unaligned_be64(srx));
	EXPECT_EQ(get_unaligned_be64(ctx) | 1 << 16, get_unaligned_be64(stx));
	EXPECT_EQ(get_unaligned_be64(stx), get_unaligned_be64(crx));
}

/* A client RPC with a message of @length bytes, sent with GSO packets of up
 * to 40 segments.
 */
static struct homa_rpc *big_gso_rpc(FIXTURE_DATA(smt_outgoing) *self,
				    int length)
{
	mock_devices[0].gso_max_segs = 40;
	mock_devices[0].gso_max_size = 100000;
	self->homa.max_gso_size = 100000;
	return unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port, 1000,
			       length, 100);
}

TEST_F(smt_outgoing, smt_rpc_geometry_init__records_fill_whole_segments)
{
	struct homa_rpc *crpc;
	struct smt_rpc *s;

	crpc = big_gso_rpc(self, 100000);
	ASSERT_NE(NULL, crpc);
	ASSERT_TRUE(is_smt_rpc(crpc));
	s = SMT_RPC(crpc);
	EXPECT_EQ(s->smt_max_pkt_data, crpc->msgout.max_seg_data);
	EXPECT_EQ(6, s->rec_segs);
	EXPECT_EQ(6 * s->smt_max_pkt_data - s->rec_pre - s->rec_post,
		  s->rec_data);
	EXPECT_GE(TLS_MAX_PAYLOAD_SIZE, s->rec_data);
	EXPECT_EQ(s->rec_data, crpc->msgout.max_gso_data);
}
TEST_F(smt_outgoing, smt_tx_seg_data__mtu_shrank)
{
	struct homa_rpc *crpc = big_gso_rpc(self, 1000);
	int seg_data;

	ASSERT_NE(NULL, crpc);
	seg_data = SMT_RPC(crpc)->smt_max_pkt_data;
	EXPECT_EQ(seg_data, smt_tx_seg_data(crpc, seg_data + 100));
	EXPECT_EQ(0, smt_tx_seg_data(crpc, seg_data - 1));
}

/* Copy @bytes bytes at @offset of @rpc's frags. */
static void read_frags(struct homa_rpc *rpc, int offset, void *to, int bytes)
{
	skb_frag_t *frag = rpc->msgout.frags;

	while (bytes > 0) {
		int n;

		while (offset >= skb_frag_size(frag)) {
			offset -= skb_frag_size(frag);
			frag++;
		}
		n = min_t(int, bytes, skb_frag_size(frag) - offset);
		memcpy(to, page_address(skb_frag_page(frag)) +
		       skb_frag_off(frag) + offset, n);
		to += n;
		offset += n;
		bytes -= n;
	}
}

TEST_F(smt_outgoing, smt_tx_skb_range__covers_message_once)
{
	int length;

	/* The last record's trailer crosses into a segment of its own for
	 * some of these lengths.
	 */
	for (length = 32800 - 1500; length < 32800; length += 1) {
		struct homa_rpc *crpc = big_gso_rpc(self, length);
		int bytes, pos, next_pos = 0, total = 0;
		u32 offset, end, next = 0;
		struct smt_rpc *s;
		u64 segs;

		ASSERT_NE(NULL, crpc);
		s = SMT_RPC(crpc);
		while (next < length) {
			struct homa_data_hdr h;

			/* Any byte of the first segment gives the same. */
			offset = next;
			end = length;
			pos = smt_tx_skb_range(crpc, &offset, &end, &bytes,
					       &segs);
			ASSERT_EQ(next, offset);
			ASSERT_GT(end, offset);
			ASSERT_EQ(next_pos + sizeof(h), pos);
			if (segs > 1)
				ASSERT_EQ(segs * (s->smt_max_pkt_data +
						  sizeof(h)) - sizeof(h),
					  bytes);
			else
				ASSERT_GE(s->smt_max_pkt_data, bytes);
			ASSERT_EQ(end, smt_tx_skb_end(crpc, offset, segs));
			read_frags(crpc, pos - sizeof(h), &h, sizeof(h));
			ASSERT_EQ(offset, ntohl(h.offset));
			next = end;
			next_pos = pos + bytes;
			total += bytes + sizeof(h);
		}
		ASSERT_EQ(length, next);
		ASSERT_EQ(crpc->msgout.frag_bytes, total);
		homa_rpc_end(crpc);
		unit_log_clear();
	}
}
TEST_F(smt_outgoing, smt_tx_skb_range__only_sealed_records)
{
	struct homa_rpc *crpc = big_gso_rpc(self, 100000);
	u32 offset = 0, end = 100000;
	int bytes, data;
	u64 segs;

	ASSERT_NE(NULL, crpc);
	data = SMT_RPC(crpc)->rec_data;
	crpc->msgout.copied_from_user = data;
	smt_tx_skb_range(crpc, &offset, &end, &bytes, &segs);
	EXPECT_EQ(data, end);
	EXPECT_EQ(6, segs);

	/* From the middle of a record to the end of the next. */
	crpc->msgout.copied_from_user = 2 * data;
	offset = smt_seg_start(SMT_RPC(crpc), 100000, 5) + 7;
	end = 100000;
	smt_tx_skb_range(crpc, &offset, &end, &bytes, &segs);
	EXPECT_EQ(smt_seg_start(SMT_RPC(crpc), 100000, 5), offset);
	EXPECT_EQ(2 * data, end);
	EXPECT_EQ(7, segs);
}
TEST_F(smt_outgoing, smt_tx_skb_range__whole_records_unless_retransmitting)
{
	struct homa_rpc *crpc = big_gso_rpc(self, 100000);
	u32 offset = 0, end = 100;
	int bytes, data;
	u64 segs;

	ASSERT_NE(NULL, crpc);
	data = SMT_RPC(crpc)->rec_data;
	crpc->msgout.copied_from_user = 100000;
	crpc->msgout.next_xmit_offset = 0;
	smt_tx_skb_range(crpc, &offset, &end, &bytes, &segs);
	EXPECT_EQ(data, end);
	EXPECT_EQ(6, segs);

	crpc->msgout.next_xmit_offset = data;
	end = 100;
	smt_tx_skb_range(crpc, &offset, &end, &bytes, &segs);
	EXPECT_EQ(smt_seg_start(SMT_RPC(crpc), 100000, 1), end);
	EXPECT_EQ(1, segs);
}
TEST_F(smt_outgoing, homa_tx_skb_alloc__smt)
{
	struct homa_rpc *crpc = big_gso_rpc(self, 100000);
	struct homa_data_hdr *h;
	struct sk_buff *skb;
	struct smt_rpc *s;
	u32 end = 100000;

	ASSERT_NE(NULL, crpc);
	s = SMT_RPC(crpc);
	skb = homa_tx_skb_alloc(crpc, s->rec_data + 7, &end);
	ASSERT_FALSE(IS_ERR(skb));
	h = homa_header(skb);
	EXPECT_EQ(s->rec_data, ntohl(h->offset));
	EXPECT_EQ(100000, ntohl(h->msg_length));
	EXPECT_EQ(40, skb_shinfo(skb)->gso_segs);
	EXPECT_EQ(s->smt_max_pkt_data + sizeof(*h), skb_shinfo(skb)->gso_size);
	EXPECT_EQ(smt_seg_start(s, 100000, 46), end);
	kfree_skb(skb);
}
TEST_F(smt_outgoing, homa_tx_skb_alloc__smt_too_many_frags)
{
	struct homa_rpc *crpc;
	struct homa_data_hdr *h;
	struct sk_buff *skb;
	struct smt_rpc *s;
	u32 end = 100000;
	int segs;

	/* Pages of 4 KB. */
	mock_no_high_order_pages = true;
	crpc = big_gso_rpc(self, 100000);
	ASSERT_NE(NULL, crpc);
	s = SMT_RPC(crpc);
	mock_max_skb_frags = 6;
	skb = homa_tx_skb_alloc(crpc, 0, &end);
	ASSERT_FALSE(IS_ERR(skb));
	h = homa_header(skb);
	segs = skb_shinfo(skb)->gso_segs;
	EXPECT_GE(6, skb_shinfo(skb)->nr_frags);
	EXPECT_EQ(smt_seg_start(s, 100000, segs), end);
	EXPECT_EQ(segs * (s->smt_max_pkt_data + sizeof(*h)), skb->len);
	kfree_skb(skb);
}
TEST_F(smt_outgoing, homa_resend_data__smt_one_segment_per_packet)
{
	struct homa_rpc *crpc = big_gso_rpc(self, 100000);
	struct smt_rpc *s;

	ASSERT_NE(NULL, crpc);
	s = SMT_RPC(crpc);
	crpc->msgout.next_xmit_offset = 100000;
	homa_rpc_lock(crpc);
	homa_resend_data(crpc, 0, smt_seg_start(s, 100000, 3));
	homa_rpc_unlock(crpc);
	EXPECT_EQ(3, homa_metrics_per_cpu()->resent_packets);
}
