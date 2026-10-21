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

FIXTURE(smt_incoming) {
	struct homa homa;
	struct homa_net *hnet;
	struct homa_sock hsk;
	struct in6_addr client_ip[1];
	int client_port;
	struct in6_addr server_ip[1];
};
FIXTURE_SETUP(smt_incoming)
{
	struct smt_aes_gcm_128_info info = {};
	int i;

	mock_ipv6 = false;
	homa_init(&self->homa);
	smt_load(&self->homa);
	self->hnet = mock_hnet(0, &self->homa);
	mock_sock_init(&self->hsk, self->hnet, 99);
	self->client_ip[0] = unit_get_in_addr("196.168.0.1");
	self->client_port = 40000;
	self->server_ip[0] = unit_get_in_addr("1.2.3.4");
	info.smt.peer_addr = self->client_ip[0].s6_addr32[3];
	info.smt.peer_port = htons(self->client_port);
	info.aes_gcm_128.info.version = TLS_1_3_VERSION;
	info.aes_gcm_128.info.cipher_type = TLS_CIPHER_AES_GCM_128;
	for (i = TLS_TX; i <= TLS_RX; i++)
		EXPECT_EQ(0, smt_setsockopt(&self->hsk.sock, SOL_TLS, i,
					    KERNEL_SOCKPTR(&info),
					    sizeof(info)));
	unit_log_clear();
}
FIXTURE_TEARDOWN(smt_incoming)
{
	homa_net_destroy(self->hnet);
	homa_destroy(&self->homa);
	/* The socket's keys go in homa_sock_destruct, before the unload. */
	mock_sock_release(&self->hsk.sock);
	smt_unload();
	unit_teardown();
}

/* A server RPC for message number @m (RPC id >> 1) of the client, or NULL
 * if SMT refuses it. With @accept, the RPC authenticates its request and
 * ends.
 */
static struct homa_rpc *request(FIXTURE_DATA(smt_incoming) *self, u64 m,
				bool accept)
{
	struct homa_data_hdr h = {};
	struct homa_rpc *srpc;

	h.common.sport = htons(self->client_port);
	h.common.dport = htons(self->hsk.port);
	h.common.type = DATA;
	h.common.sender_id = cpu_to_be64(2 * m);
	h.msg_length = htonl(100);
	srpc = homa_rpc_alloc_server(&self->hsk, self->client_ip, &h);
	if (IS_ERR(srpc))
		return NULL;
	if (accept) {
		smt_replay_accept(srpc);
		homa_rpc_end(srpc);
	}
	homa_rpc_unlock(srpc);
	return srpc;
}

TEST_F(smt_incoming, smt_replay__drops_authenticated_request)
{
	ASSERT_NE(NULL, request(self, 10, true));
	EXPECT_EQ(NULL, request(self, 10, false));
	EXPECT_EQ(1, homa_metrics_per_cpu()->smt_replay_drops);
	EXPECT_NE(NULL, request(self, 9, false));
}
TEST_F(smt_incoming, smt_replay__drops_request_older_than_window)
{
	ASSERT_NE(NULL, request(self, SMT_REPLAY_WINDOW + 5, true));
	EXPECT_EQ(NULL, request(self, 5, false));
	EXPECT_EQ(1, homa_metrics_per_cpu()->smt_replay_too_old);
	EXPECT_NE(NULL, request(self, 6, false));
}
TEST_F(smt_incoming, smt_replay_accept__clears_slots_it_skips)
{
	ASSERT_NE(NULL, request(self, 5, true));
	ASSERT_NE(NULL, request(self, SMT_REPLAY_WINDOW + 10, true));

	/* Slot 5 is that of message 5, which the window no longer covers. */
	EXPECT_NE(NULL, request(self, SMT_REPLAY_WINDOW + 5, false));
	EXPECT_EQ(0, homa_metrics_per_cpu()->smt_replay_drops);
}

/* Where smt_calc_rx_logical_info places a DATA packet of @srpc with @bytes
 * bytes after its homa_data_hdr.
 */
static struct smt_rx_logical_info packet(FIXTURE_DATA(smt_incoming) *self,
					 struct homa_rpc *srpc, int offset,
					 int bytes)
{
	struct smt_rx_logical_info info;
	struct homa_data_hdr h = {};
	struct sk_buff *skb;

	h.common.type = DATA;
	h.offset = htonl(offset);
	h.msg_length = htonl(srpc->msgin.length);
	skb = mock_skb_alloc(self->client_ip, self->server_ip, &h.common,
			     bytes, 0);
	info = smt_calc_rx_logical_info(srpc, skb);
	kfree_skb(skb);
	return info;
}

TEST_F(smt_incoming, smt_calc_rx_logical_info__every_segment)
{
	struct homa_rpc *srpc = request(self, 10, false);
	struct smt_rx_logical_info info;
	struct smt_rpc *s;
	int length;

	ASSERT_NE(NULL, srpc);
	s = SMT_RPC(srpc);

	/* The last record's trailer crosses into a segment of its own for
	 * some of these lengths.
	 */
	for (length = 2 * s->rec_data - 40; length < 2 * s->rec_data + 40;
	     length++) {
		int offset = 0, wire = 0;

		srpc->msgin.length = length;
		while (offset < length) {
			int end, bytes, rec = offset / s->rec_data;

			end = smt_seg_start(s, length,
					    smt_seg_index(s, length, offset) + 1);
			ASSERT_GT(end, offset);
			bytes = end - offset;
			if (offset % s->rec_data == 0)
				bytes += s->rec_pre;
			if (end == length || end % s->rec_data == 0)
				bytes += s->rec_post;
			ASSERT_GE(s->smt_max_pkt_data, bytes);
			info = packet(self, srpc, offset, bytes);
			ASSERT_EQ(offset, info.start);
			ASSERT_EQ(end, info.end);
			ASSERT_EQ(min((rec + 1) * s->rec_data, length),
				  info.record_end);
			wire += bytes;
			offset = end;
		}
		EXPECT_EQ(length + DIV_ROUND_UP(length, s->rec_data) *
			  (s->rec_pre + s->rec_post), wire);
	}
}
TEST_F(smt_incoming, smt_calc_rx_logical_info__not_a_segment)
{
	struct homa_rpc *srpc = request(self, 10, false);
	struct smt_rpc *s;
	int first;

	ASSERT_NE(NULL, srpc);
	s = SMT_RPC(srpc);
	srpc->msgin.length = 10000;
	first = s->smt_max_pkt_data - s->rec_pre;
	EXPECT_EQ(0, packet(self, srpc, 0, s->smt_max_pkt_data).start);
	EXPECT_EQ(first, packet(self, srpc, first, s->smt_max_pkt_data).start);

	/* Wrong size, wrong offset, beyond the message. */
	EXPECT_EQ(10000, packet(self, srpc, 0, s->smt_max_pkt_data - 1).start);
	EXPECT_EQ(10000, packet(self, srpc, 0, s->smt_max_pkt_data + 1).start);
	EXPECT_EQ(10000, packet(self, srpc, first + 1,
				s->smt_max_pkt_data).start);
	EXPECT_EQ(10000, packet(self, srpc, 10000, 100).start);
	EXPECT_EQ(10000, packet(self, srpc, -1, 100).start);
}
TEST_F(smt_incoming, homa_add_packet__smt_sorts_and_drops)
{
	struct homa_rpc *srpc = request(self, 10, false);
	struct homa_data_hdr h = {};
	int order[] = {2, 0, 2, 1}, i;
	struct sk_buff *skb;
	struct smt_rpc *s;

	ASSERT_NE(NULL, srpc);
	s = SMT_RPC(srpc);
	srpc->msgin.length = 10000;
	srpc->msgin.bytes_remaining = 10000;
	h.common.type = DATA;
	h.msg_length = htonl(10000);
	for (i = 0; i < 4; i++) {
		h.offset = htonl(smt_seg_start(s, 10000, order[i]));
		skb = mock_skb_alloc(self->client_ip, self->server_ip,
				     &h.common, s->smt_max_pkt_data, 0);
		homa_add_packet(srpc, skb);
		kfree_skb(skb);
		EXPECT_FALSE(smt_record_complete(srpc));
	}
	EXPECT_EQ(3, skb_queue_len(&srpc->msgin.packets));
	i = 0;
	skb_queue_walk(&srpc->msgin.packets, skb)
		EXPECT_EQ(smt_seg_start(s, 10000, i++), SMT_RX_INFO(skb)->start);
	EXPECT_EQ(10000 - smt_seg_start(s, 10000, 3),
		  srpc->msgin.bytes_remaining);
}
