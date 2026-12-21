// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+

#include "smt_impl.h"

#include "homa_peer.h"
#include "homa_pool.h"
#include "homa_rpc.h"

#include <crypto/aead.h>
#include <crypto/scatterwalk.h>
#include <linux/crypto.h>
#include <linux/mm.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>
#ifdef CONFIG_X86_64
#include <asm/fpu/api.h>
#endif
#include <linux/unaligned.h>
#include <net/tls.h>

#include "homa_tx_pool.h"

static struct smt_sw_crypto *smt_sw_pop_crypto(struct smt_sw_context *sw_ctx)
{
	struct smt_sw_crypto *crypto;

	spin_lock_bh(&sw_ctx->crypto_list_lock);
	if (list_empty(&sw_ctx->crypto_list)) {
		spin_unlock_bh(&sw_ctx->crypto_list_lock);
		return NULL;
	}
	crypto = list_first_entry(&sw_ctx->crypto_list,
				  struct smt_sw_crypto, list);
	list_del(&crypto->list);
	spin_unlock_bh(&sw_ctx->crypto_list_lock);
	return crypto;
}

/* The entries take turns. To put the entry back at the front, so that the
 * next call takes the one used last, made no measurable difference: 64 B
 * RPCs, one key, one call at a time (p50 27.5 us with both orders),
 * 160000 RPC/s and full load (2026-12-28, two Xeon E5-2640 v4 hosts).
 */
static void smt_sw_push_crypto(struct smt_sw_context *sw_ctx,
			       struct smt_sw_crypto *crypto)
{
	spin_lock_bh(&sw_ctx->crypto_list_lock);
	list_add_tail(&crypto->list, &sw_ctx->crypto_list);
	spin_unlock_bh(&sw_ctx->crypto_list_lock);
}

/* Allocate a new crypto_aead + aead_request bound to @info's key. May
 * sleep (crypto_alloc_aead).
 */
static struct smt_sw_crypto *
smt_sw_alloc_crypto(const union tls_crypto_context *info)
{
	struct smt_sw_crypto *crypto;
	int rc;

	crypto = kzalloc(sizeof(*crypto), GFP_KERNEL);
	if (!crypto)
		return ERR_PTR(-ENOMEM);
	INIT_LIST_HEAD(&crypto->list);

	crypto->tfm = crypto_alloc_aead("gcm(aes)", 0, 0);
	if (IS_ERR(crypto->tfm)) {
		rc = PTR_ERR(crypto->tfm);
		kfree(crypto);
		return ERR_PTR(rc);
	}
	rc = crypto_aead_setkey(crypto->tfm, smt_crypto_key(info),
				smt_crypto_key_size(info));
	if (rc)
		goto err_free_tfm;
	rc = crypto_aead_setauthsize(crypto->tfm,
				     TLS_CIPHER_AES_GCM_128_TAG_SIZE);
	if (rc)
		goto err_free_tfm;

	crypto->aead_req = aead_request_alloc(crypto->tfm, GFP_KERNEL);
	if (!crypto->aead_req) {
		rc = -ENOMEM;
		goto err_free_tfm;
	}
	return crypto;

err_free_tfm:
	crypto_free_aead(crypto->tfm);
	kfree(crypto);
	return ERR_PTR(rc);
}

/**
 * smt_sw_ctx_alloc() - Allocate a crypto pool for one direction's key.
 * May sleep, so it must not be called in atomic context. Entries are
 * borrowed for one encrypt/decrypt call, so the pool rarely grows past
 * the number of CPUs; smt_sw_borrow_crypto adds entries if it runs dry.
 * @info:  The key.
 * @n:     Number of entries to pre-allocate (capped at the number of
 *         online CPUs).
 * Return: The pool, or an ERR_PTR.
 */
struct smt_sw_context *
smt_sw_ctx_alloc(const union tls_crypto_context *info, int n)
{
	struct smt_sw_context *sw_ctx;
	struct smt_sw_crypto *crypto;
	int i;

	sw_ctx = kmalloc(sizeof(*sw_ctx), GFP_KERNEL);
	if (!sw_ctx)
		return ERR_PTR(-ENOMEM);
	INIT_LIST_HEAD(&sw_ctx->crypto_list);
	spin_lock_init(&sw_ctx->crypto_list_lock);
	refcount_set(&sw_ctx->refs, 1);

	n = min_t(int, num_online_cpus(), n);
	for (i = 0; i < n; i++) {
		crypto = smt_sw_alloc_crypto(info);
		if (IS_ERR(crypto))
			break;
		list_add_tail(&crypto->list, &sw_ctx->crypto_list);
	}
	return sw_ctx;
}

/* The kernel's AES-GCM for CPUs without VAES (aesni-avx) mixes VEX and legacy SSE
 * instructions, and kernel_fpu_begin does not clear the upper halves of the YMM
 * registers. A kernel thread can find them dirty from the last user task, and
 * keeps them until it leaves the CPU. On Haswell and Broadwell each change
 * between the two encodings then takes about 100 cycles.
 */
static void smt_sw_clean_ymm(void)
{
#ifdef CONFIG_X86_64
	if (!boot_cpu_has(X86_FEATURE_AVX))
		return;
	kernel_fpu_begin();
	asm volatile("vzeroupper");
	kernel_fpu_end();
#endif
}

/**
 * smt_sw_ctx_put() - Drop a reference to a pool, freeing it with the last.
 * @sw_ctx:  The pool; NULL is ignored.
 */
void smt_sw_ctx_put(struct smt_sw_context *sw_ctx)
{
	struct smt_sw_crypto *crypto, *tmp;

	if (!sw_ctx || !refcount_dec_and_test(&sw_ctx->refs))
		return;
	list_for_each_entry_safe(crypto, tmp, &sw_ctx->crypto_list, list) {
		list_del(&crypto->list);
		aead_request_free(crypto->aead_req);
		crypto_free_aead(crypto->tfm);
		kfree(crypto);
	}
	kfree(sw_ctx);
}

/* Initialize per-RPC rec_seq and nonce base (see smt_nonce) from the
 * context's crypto_info. The crypto tfm is borrowed lazily on first
 * encrypt/decrypt call.
 */
void smt_sw_init_rpc(struct homa_rpc *rpc, int tx)
{
	struct smt_context *ctx = SMT_RPC(rpc)->ctx;
	union tls_crypto_context *info = tx ? &ctx->crypto_send :
					      &ctx->crypto_recv;
	struct smt_rpc_sw_context *r =
		tx ? smt_rpc_sw_tx(rpc) : smt_rpc_sw_rx(rpc);

	BUILD_BUG_ON(sizeof(struct smt_rpc_sw_context) >
		     sizeof(((struct smt_rpc *)0)->smt_rpc_crypto_tx));

	smt_rpc_init_rec_seq(rpc, tx, r->rec_seq);
	memcpy(r->iv, smt_crypto_salt(info), TLS_CIPHER_AES_GCM_128_SALT_SIZE);
	if (info->info.version == TLS_1_3_VERSION)
		memcpy(r->iv + TLS_CIPHER_AES_GCM_128_SALT_SIZE,
		       smt_crypto_iv(info), TLS_CIPHER_AES_GCM_128_IV_SIZE);
	else
		memset(r->iv + TLS_CIPHER_AES_GCM_128_SALT_SIZE, 0,
		       TLS_CIPHER_AES_GCM_128_IV_SIZE);
}

/* Borrow a crypto pool entry for one encrypt/decrypt call. The entry is
 * released back via smt_sw_push_crypto at the end of the call. The pool
 * is pre-populated by smt_sw_ctx_alloc, so the alloc-on-empty
 * branch should not fire in steady state.
 */
static struct smt_sw_crypto *smt_sw_borrow_crypto(struct homa_rpc *rpc,
						  int tx)
{
	struct smt_context *ctx = SMT_RPC(rpc)->ctx;
	struct smt_sw_context *sw_ctx;
	struct smt_sw_crypto *crypto;

	sw_ctx = tx ? ctx->offload_tx : ctx->offload_rx;
	crypto = smt_sw_pop_crypto(sw_ctx);
	if (!crypto) {
		crypto = smt_sw_alloc_crypto(tx ? &ctx->crypto_send :
						     &ctx->crypto_recv);
		if (IS_ERR(crypto))
			return crypto;
	}
	return crypto;
}

static int smt_sw_do_crypt(struct smt_sw_crypto *crypto,
			   struct scatterlist *sgin,
			   struct scatterlist *sgout, int aad_len,
			   int crypt_len, u8 *iv, bool encrypt)
{
	struct aead_request *req = crypto->aead_req;
	DECLARE_CRYPTO_WAIT(wait);
	int ret;

	smt_sw_clean_ymm();
	/* tfm pinned by aead_request_alloc. */
	aead_request_set_callback(req, CRYPTO_TFM_REQ_MAY_BACKLOG,
				  crypto_req_done, &wait);
	aead_request_set_ad(req, aad_len);
	aead_request_set_crypt(req, sgin, sgout, crypt_len, iv);

	ret = crypto_wait_req(encrypt ? crypto_aead_encrypt(req)
				      : crypto_aead_decrypt(req),
			      &wait);
	return ret;
}

/**
 * smt_sw_aad() - Write the AAD of a record to crypto->aad: in TLS 1.2 the
 * sequence number then the header with the plaintext length, in TLS 1.3
 * the record header (its length counts the tag).
 * @rpc:          The SMT RPC owning the record.
 * @crypto:       Pool entry sealing or opening the record.
 * @seq:          The record's sequence number.
 * @payload_len:  Bytes of plaintext in the record (seg_hdrs, data and, in
 *                TLS 1.3, the content type).
 * Return:        Bytes of AAD.
 */
static int smt_sw_aad(struct homa_rpc *rpc, struct smt_sw_crypto *crypto,
		      u64 seq, int payload_len)
{
	int aad_len, len;
	u8 *hdr;

	if (smt_rpc_tls13(rpc)) {
		aad_len = TLS_HEADER_SIZE;
		len = payload_len + TLS_CIPHER_AES_GCM_128_TAG_SIZE;
	} else {
		aad_len = TLS_HEADER_SIZE + TLS_CIPHER_AES_GCM_128_REC_SEQ_SIZE;
		len = payload_len;
		put_unaligned_be64(seq, crypto->aad);
	}
	hdr = crypto->aad + aad_len - TLS_HEADER_SIZE;
	hdr[0] = 0x17;
	hdr[1] = 0x03;
	hdr[2] = 0x03;
	put_unaligned_be16(len, hdr + 3);
	return aad_len;
}

/**
 * smt_sw_encrypt() - Encrypt one outgoing record in place in
 * rpc->msgout.frags.
 * @rpc:          The SMT RPC owning the record.
 * @rec:          Index of the record within the message.
 * @pos:          Position in rpc->msgout.frags of the record's first byte.
 * @payload_len:  Bytes of plaintext in the record (seg_hdrs, data and, in
 *                TLS 1.3, the content type); the 16-byte tag follows
 *                them and is overwritten.
 * Return:        Zero for success, otherwise a negative errno.
 */
int smt_sw_encrypt(struct homa_rpc *rpc, u32 rec,
		   const struct homa_frag_filler *pos, int payload_len)
{
	struct smt_rpc_sw_context *r = smt_rpc_sw_tx(rpc);
	struct smt_sw_context *sw_ctx = SMT_RPC(rpc)->ctx->offload_tx;
	int bytes = payload_len + TLS_CIPHER_AES_GCM_128_TAG_SIZE;
	u64 seq = get_unaligned_be64(r->rec_seq) + rec;
	u8 iv[TLS_CIPHER_AES_GCM_128_SALT_SIZE +
	      TLS_CIPHER_AES_GCM_128_IV_SIZE];
	int frags_left = pos->num_frags;
	skb_frag_t *frag = pos->frag;
	int off = pos->offset;
	struct smt_sw_crypto *crypto;
	struct scatterlist *sg;
	int aad_len, nsg, ret;

	crypto = smt_sw_borrow_crypto(rpc, 1);
	if (IS_ERR(crypto))
		return PTR_ERR(crypto);

	aad_len = smt_sw_aad(rpc, crypto, seq, payload_len);
	smt_nonce(iv, r->iv, seq);

	sg = crypto->crypt_sg;
	sg_init_table(sg, min(frags_left + 1, SMT_MAX_CRYPT_SG));
	sg_set_buf(&sg[0], crypto->aad, aad_len);
	for (nsg = 1; bytes > 0; nsg++) {
		int n;

		while (off >= skb_frag_size(frag)) {
			off -= skb_frag_size(frag);
			frag++;
			if (--frags_left <= 0) {
				ret = -EINVAL;
				goto out;
			}
		}
		if (unlikely(nsg >= SMT_MAX_CRYPT_SG)) {
			ret = -EMSGSIZE;
			goto out;
		}
		n = min_t(int, bytes, skb_frag_size(frag) - off);
		sg_set_page(&sg[nsg], skb_frag_page(frag), n,
			    skb_frag_off(frag) + off);
		off += n;
		bytes -= n;
	}
	sg_mark_end(&sg[nsg - 1]);

	ret = smt_sw_do_crypt(crypto, sg, sg, aad_len, payload_len, iv, true);
	if (unlikely(ret))
		smt_pr_err("%s: encrypt failed %d\n", __func__, ret);
out:
	smt_sw_push_crypto(sw_ctx, crypto);
	return ret;
}

#ifdef CONFIG_SMT_RX_ALIGN
/* Exchange the last moved[i] bytes of skb i's ciphertext with the moved[i]
 * header bytes just before skb i+1's (smt_sw_decrypt picks moved[i] so that
 * every skb's part of its sg ends on a 16-byte boundary of the ciphertext:
 * x86 AES-GCM then steps from skb to skb instead of bouncing 16 bytes across
 * each boundary). The headers were parsed in softirq and the regions don't
 * overlap, so a second call puts every byte back.
 */
static void smt_sw_rx_swap(struct sk_buff **skbs, int n, const u8 *moved)
{
	int i, j;

	for (i = 0; i + 1 < n && i < SMT_MAX_RECORD_SEGS; i++) {
		u8 *a = skbs[i]->data + skbs[i]->len - moved[i];
		u8 *b = skbs[i + 1]->data + SMT_SW_SGVEC_OFFSET - moved[i];

		for (j = 0; j < moved[i]; j++)
			swap(a[j], b[j]);
	}
}
#endif

/* With CONFIG_SMT_RX_ZC, the smallest record from a NIC decrypted straight
 * into the user's buffers; for smaller ones the copy cost less (measured
 * when each record pinned its pages).
 */
#define SMT_RX_ZC_MIN 4096

/**
 * smt_sw_rx_zc_sg() - Build crypto->zc_sg, the destination for decrypting
 * a record straight into @rpc's buffers: the plaintext's data parts go to
 * their place in the bpages (pinned by homa_pool_pin), its seg_hdrs, like
 * the AAD, to scratch, and with TLS 1.3 its last block, which ends with the
 * content type, to crypto->zc_tail (see smt_sw_rx_zc_tls13).
 * @rpc:         RPC receiving the record.
 * @crypto:      Pool entry decrypting it.
 * @rec_offset:  Message offset of the record's data.
 * @rec_len:     Bytes of data in the record.
 * @out_len:     Bytes of plaintext the record decrypts to.
 * Return:       Zero, or a negative errno.
 */
static int smt_sw_rx_zc_sg(struct homa_rpc *rpc, struct smt_sw_crypto *crypto,
			   int rec_offset, int rec_len, int out_len)
{
	int msd = SMT_RPC(rpc)->smt_max_pkt_data, pre = SMT_RPC(rpc)->rec_pre;
	int segs = DIV_ROUND_UP(rec_len + pre, SMT_SEG_DATA(msd));
	int nents = min_t(int, SMT_RX_ZC_NENTS(segs), SMT_MAX_CRYPT_SG);
	/* Data in TLS 1.3's last block, which goes to zc_tail whole: split
	 * between the bpages and zc_tail it would split an AES block. (With
	 * seg_hdrs, that block may hold one; their entries split blocks
	 * anyway.)
	 */
	int tail = !SMT_SEG_HDR && smt_rpc_tls13(rpc) ?
		   rec_len % AES_BLOCK_SIZE : 0;
	int offset = rec_offset, end = rec_offset + rec_len - tail;
	struct homa_pool *pool = rpc->hsk->buffer_pool;
	struct scatterlist *sg = crypto->zc_sg;
	int nsg = 0, span_end = rec_offset;
	struct page **pages = NULL;
	unsigned long pos = 0;
	int seg;

	/* The record must decrypt to the layout smt_tx_fill gives it. */
	if (segs * SMT_SEG_HDR + rec_len + smt_rpc_tls13(rpc) != out_len ||
	    rec_offset + rec_len > rpc->msgin.length)
		return -EINVAL;

	sg_init_table(sg, nents);
	sg_set_buf(&sg[nsg++], crypto->zc_junk, pre);
	for (seg = 0; seg < segs; seg++) {
		int chunk = end - offset;

		/* Without seg_hdrs the data is one run, split only at page
		 * boundaries: an entry per segment would split AES blocks.
		 */
		if (SMT_SEG_HDR) {
			chunk = min(chunk, SMT_SEG_DATA(msd) - (seg ? 0 : pre));
			sg_set_buf(&sg[nsg++], crypto->zc_junk, SMT_SEG_HDR);
		}
		while (chunk > 0) {
			int len;

			/* The bpage span at offset; pos is its place in
			 * the pool, and *pages the page holding pos.
			 */
			if (offset == span_end) {
				char __user *addr;
				int avail;

				addr = homa_pool_get_buffer(rpc, offset, &avail);
				pos = addr - pool->region;
				pages = homa_pool_pin(pool,
						      pos >> HOMA_BPAGE_SHIFT);
				if (IS_ERR(pages))
					return PTR_ERR(pages);
				pages += (pos & (HOMA_BPAGE_SIZE - 1)) >>
					 PAGE_SHIFT;
				span_end = offset + min(avail, end - offset);
			}
			if (unlikely(nsg >= nents - 1))
				return -E2BIG;
			len = min3(chunk, span_end - offset,
				   (int)(PAGE_SIZE - (pos & ~PAGE_MASK)));
			sg_set_page(&sg[nsg++], *pages, len, pos & ~PAGE_MASK);
			pos += len;
			offset += len;
			chunk -= len;
			if (!(pos & ~PAGE_MASK))
				pages++;
		}
	}
	if (smt_rpc_tls13(rpc)) {
		crypto->zc_tail_len = tail;
		sg_set_buf(&sg[nsg++], crypto->zc_tail, tail + 1);
	}
	sg_mark_end(&sg[nsg - 1]);
	return 0;
}

/**
 * smt_sw_rx_zc_tls13() - Finish a TLS 1.3 record decrypted into zc_sg: check
 * its content type, which must be application data (SMT never pads), and
 * copy the data before it in crypto->zc_tail to the message.
 * @rpc:      RPC receiving the record.
 * @crypto:   Pool entry that decrypted it.
 * @rec_end:  Message offset just past the record's data.
 * Return:    Zero, or a negative errno.
 */
static int smt_sw_rx_zc_tls13(struct homa_rpc *rpc,
			      struct smt_sw_crypto *crypto, int rec_end)
{
	int tail = crypto->zc_tail_len, done = 0;

	if (unlikely(crypto->zc_tail[tail] != 0x17))
		return -EBADMSG;
	while (done < tail) {
		char __user *addr;
		int avail;

		addr = homa_pool_get_buffer(rpc, rec_end - tail + done, &avail);
		avail = min(avail, tail - done);
		if (copy_to_user(addr, crypto->zc_tail + done, avail))
			return -EFAULT;
		done += avail;
	}
	return 0;
}

/**
 * smt_sw_rx_done() - Account for a record that authenticated: advance the
 * receive sequence number and, for a request's first record, the replay
 * window.
 * @rpc:         SMT RPC.
 * @rec_offset:  Message offset of the record's data.
 */
static void smt_sw_rx_done(struct homa_rpc *rpc, int rec_offset)
{
	struct smt_rpc_sw_context *r = smt_rpc_sw_rx(rpc);

	smt_bigint_increment(r->rec_seq, sizeof(r->rec_seq));
#ifndef CONFIG_SMT_NO_REPLAY_GUARD
	if (!homa_is_client(rpc->id) && rec_offset == 0)
		smt_replay_accept(rpc);
#endif
}

/**
 * smt_sw_decrypt_gso() - Decrypt the records of a GSO packet that nothing
 * segmented (see homa_gso_interleaved) straight into the user's buffers.
 * Such a packet comes from a sender on this host, and its frags are the
 * sender's rpc->msgout.frags, which keep the ciphertext for
 * retransmission: nothing in the packet is written, the AAD included.
 * @rpc:         SMT RPC.
 * @skb:         The packet, skb->data at its Homa header. Its records
 *               follow each other from offset SMT_SW_SGVEC_OFFSET.
 * @rec_offset:  Message offset of the data of the packet's first record.
 * @len:         Bytes of data in the packet's records.
 * Return:       Zero for success, otherwise a negative errno.
 */
static int smt_sw_decrypt_gso(struct homa_rpc *rpc, struct sk_buff *skb,
			      int rec_offset, int len)
{
	struct smt_rpc_sw_context *r = smt_rpc_sw_rx(rpc);
	struct smt_sw_context *sw_ctx = SMT_RPC(rpc)->ctx->offload_rx;
	int pos = SMT_SW_SGVEC_OFFSET;
	int full = smt_rx_full_rec_wire(rpc, skb, skb->len - pos);
	u8 iv[TLS_CIPHER_AES_GCM_128_SALT_SIZE +
	      TLS_CIPHER_AES_GCM_128_IV_SIZE];
	struct smt_sw_crypto *crypto;
	int ret = 0;

	crypto = smt_sw_borrow_crypto(rpc, 0);
	if (IS_ERR(crypto))
		return PTR_ERR(crypto);

	while (pos < skb->len) {
		int wire = min(full, (int)skb->len - pos);
		int rec_len = smt_rx_rec_data_len(rpc, wire);
		int out_len = wire - SMT_RPC(rpc)->rec_pre -
			      TLS_CIPHER_AES_GCM_128_TAG_SIZE;
		u64 seq = get_unaligned_be64(r->rec_seq);
		struct scatterlist *sg = crypto->crypt_sg;
		int aad_len, nsg;

		if (unlikely(rec_len <= 0 || rec_len > len)) {
			ret = -EBADMSG;
			break;
		}
		aad_len = smt_sw_aad(rpc, crypto, seq, out_len);
		sg_init_table(sg, skb_shinfo(skb)->nr_frags + 2);
		sg_set_buf(&sg[0], crypto->aad, aad_len);
		nsg = skb_to_sgvec_nomark(skb, &sg[1], pos + aad_len,
					  wire - aad_len);
		if (unlikely(nsg <= 0)) {
			ret = nsg ?: -EINVAL;
			break;
		}
		sg_mark_end(&sg[nsg]);

		ret = smt_sw_rx_zc_sg(rpc, crypto, rec_offset, rec_len,
				      out_len);
		if (unlikely(ret))
			break;
		smt_nonce(iv, r->iv, seq);
		ret = smt_sw_do_crypt(crypto, sg, crypto->zc_sg, aad_len,
				      wire - aad_len, iv, false);
		if (unlikely(ret))
			break;
		if (smt_rpc_tls13(rpc)) {
			ret = smt_sw_rx_zc_tls13(rpc, crypto,
						 rec_offset + rec_len);
			if (unlikely(ret))
				break;
		}
		smt_sw_rx_done(rpc, rec_offset);
		pos += wire;
		rec_offset += rec_len;
		len -= rec_len;
	}
	if (!ret && len)
		ret = -EBADMSG;
	if (ret == -EBADMSG)
		INC_METRIC(smt_decrypt_errors, 1);
	smt_sw_push_crypto(sw_ctx, crypto);
	return ret;
}

/**
 * smt_sw_decrypt() - Decrypt an assembled record, in place or straight into
 * the user's buffers: always for frags lent by a sender on this host
 * (SKBFL_SHARED_FRAG, see smt_tx_skb_hdr), and with CONFIG_SMT_RX_ZC for a
 * large enough record.
 * @rpc:        SMT RPC.
 * @skbs:       Array of skbs that together form exactly one TLS record, in
 *              order, or one GSO packet that nothing segmented, which holds
 *              whole records (see smt_sw_decrypt_gso). The first skb must
 *              be the record's first segment and carry smt_h in its linear
 *              part at offset SMT_SW_SGVEC_OFFSET. The last skb must carry
 *              the trailer.
 * @n:          Number of skbs.
 * @rec_offset: Message offset of the record's data.
 * @rec_len:    Bytes of data in the record.
 * @delivered:  Set to whether the data is in the user's buffers; if not,
 *              the plaintext (seg_hdrs and segment data) is in the skbs.
 */
int smt_sw_decrypt(struct homa_rpc *rpc, struct sk_buff **skbs, int n,
		   int rec_offset, int rec_len, bool *delivered)
{
	struct smt_rpc_sw_context *r = smt_rpc_sw_rx(rpc);
	struct smt_sw_context *sw_ctx = SMT_RPC(rpc)->ctx->offload_rx;
	int pre = SMT_RPC(rpc)->rec_pre, post = SMT_RPC(rpc)->rec_post;
	u8 iv[TLS_CIPHER_AES_GCM_128_SALT_SIZE +
	      TLS_CIPHER_AES_GCM_128_IV_SIZE];
	struct smt_sw_crypto *crypto;
	struct scatterlist *sg;
	u8 *smt_h, type = 0;
	int i, nsg_total = 0, ret, crypt_len;
	int total_sg_bytes = 0;
#ifdef CONFIG_SMT_RX_ALIGN
	/* Ciphertext in the sg so far, and what moves to the next skb. */
	int stream = 0, carry = 0;
	u8 moved[SMT_MAX_RECORD_SEGS] = {};
#endif
	struct scatterlist *dst;
	bool lent = false;

	*delivered = false;

	if (n <= 0)
		return -EINVAL;

	if (unlikely(homa_gso_interleaved(skbs[0]))) {
		ret = smt_sw_decrypt_gso(rpc, skbs[0], rec_offset, rec_len);
		*delivered = !ret;
		return ret;
	}

	crypto = smt_sw_borrow_crypto(rpc, 0);
	if (IS_ERR(crypto))
		return PTR_ERR(crypto);

	sg = crypto->crypt_sg;
	{
		int max_nsg = 0;

		for (i = 0; i < n; i++) {
			max_nsg += skb_shinfo(skbs[i])->nr_frags + 1;
			lent |= skb_has_shared_frag(skbs[i]);
		}
		if (max_nsg < 1)
			max_nsg = 1;
		if (max_nsg > SMT_MAX_CRYPT_SG)
			max_nsg = SMT_MAX_CRYPT_SG;
		sg_init_table(sg, max_nsg);
	}

	for (i = 0; i < n; i++) {
		struct sk_buff *skb = skbs[i];
		int offset = SMT_SW_SGVEC_OFFSET;
		int len = skb->len - offset;
		int nsg;

		if (unlikely(len <= 0))
			continue;
		if (unlikely(nsg_total >= SMT_MAX_CRYPT_SG - 4)) {
			ret = -EMSGSIZE;
			goto out;
		}
		/* Fast path: NIC delivers small skbs entirely in linear; build
		 * one sg entry directly. Multi-frag skbs (GRO jumbo) fall back
		 * to skb_to_sgvec_nomark.
		 */
		if (likely(skb_shinfo(skb)->nr_frags == 0)) {
#ifdef CONFIG_SMT_RX_ALIGN
			int own = len - (i ? 0 : pre);
			int r = (stream + carry + own) % 16;

			/* See smt_sw_rx_swap, which puts the previous skb's
			 * carry bytes just before this skb's ciphertext.
			 */
			if (r && r <= own && i + 1 < n &&
			    i < SMT_MAX_RECORD_SEGS &&
			    !skb_shinfo(skbs[i + 1])->nr_frags &&
			    skbs[i + 1]->len > offset)
				moved[i] = r;
			else
				r = 0;
			sg_set_buf(&sg[nsg_total], skb->data + offset - carry,
				   len + carry - r);
			stream += carry + own - r;
			carry = r;
#else
			sg_set_buf(&sg[nsg_total], skb->data + offset, len);
#endif
			nsg = 1;
		} else {
			nsg = skb_to_sgvec_nomark(skb, &sg[nsg_total], offset,
						  len);
			if (nsg <= 0) {
				ret = nsg < 0 ? nsg : -EINVAL;
				goto out;
			}
#ifdef CONFIG_SMT_RX_ALIGN
			stream += len - (i ? 0 : pre);
#endif
		}
		nsg_total += nsg;
		total_sg_bytes += len;
	}
	if (nsg_total == 0) {
		ret = -EINVAL;
		goto out;
	}
	sg_mark_end(&sg[nsg_total - 1]);

	/* rec_len comes from the received record header, which TLS 1.2 does
	 * not authenticate: its AAD below has the length of the skbs instead.
	 */
	if (total_sg_bytes < pre + post ||
	    smt_rx_rec_data_len(rpc, total_sg_bytes) != rec_len) {
		ret = -EBADMSG;
		goto out;
	}
	crypt_len = total_sg_bytes - pre;

	/* The AAD takes the place of smt_h. TLS 1.3's is the record header
	 * as received; TLS 1.2's is the sequence number (which the explicit
	 * nonce is overwritten with) and the header with the plaintext
	 * length.
	 */
	smt_h = skbs[0]->data + SMT_SW_SGVEC_OFFSET;
	if (!smt_rpc_tls13(rpc)) {
		memcpy(smt_h, r->rec_seq, TLS_CIPHER_AES_GCM_128_IV_SIZE);
		smt_h[TLS_CIPHER_AES_GCM_128_IV_SIZE + 0] = 0x17;
		smt_h[TLS_CIPHER_AES_GCM_128_IV_SIZE + 1] = 0x03;
		smt_h[TLS_CIPHER_AES_GCM_128_IV_SIZE + 2] = 0x03;
		put_unaligned_be16(crypt_len - post,
				   smt_h + TLS_CIPHER_AES_GCM_128_IV_SIZE + 3);
	}
	smt_nonce(iv, r->iv, get_unaligned_be64(r->rec_seq));

	smt_pr_devel(KERN_NOTICE "smt_sw_decrypt: rpc %lld n=%d crypt_len=%d total_sg_bytes=%d record_start=%d record_len=%d rec_seq=%*phN\n",
	       rpc->id, n, crypt_len, total_sg_bytes,
	       SMT_RX_INFO(skbs[0])->start, SMT_RX_INFO(skbs[0])->record_data_len,
	       TLS_CIPHER_AES_GCM_128_REC_SEQ_SIZE, r->rec_seq);

	dst = sg;
	if (unlikely(lent) ||
	    (IS_ENABLED(CONFIG_SMT_RX_ZC) && rec_len >= SMT_RX_ZC_MIN)) {
		ret = smt_sw_rx_zc_sg(rpc, crypto, rec_offset, rec_len,
				      crypt_len - TLS_CIPHER_AES_GCM_128_TAG_SIZE);
		if (!ret) {
			dst = crypto->zc_sg;
		} else if (lent) {
			/* Decrypting in place would write the sender's
			 * frags.
			 */
			goto out;
		}
	}
#ifdef CONFIG_SMT_RX_ALIGN
	smt_sw_rx_swap(skbs, n, moved);
#endif
	/* The AAD is the first pre bytes, smt_h's place, in both versions. */
	ret = smt_sw_do_crypt(crypto, sg, dst, pre, crypt_len, iv, false);
	/* TLS 1.3's content type, while sg still maps the plaintext. */
	if (smt_rpc_tls13(rpc) && dst == sg)
		scatterwalk_map_and_copy(&type, sg, total_sg_bytes - post, 1, 0);
#ifdef CONFIG_SMT_RX_ALIGN
	smt_sw_rx_swap(skbs, n, moved);
#endif
	if (unlikely(ret))
		goto out;

	/* TLS 1.3: the plaintext ends with its content type, which must be
	 * application data (SMT never pads).
	 */
	if (smt_rpc_tls13(rpc)) {
		if (dst != sg)
			ret = smt_sw_rx_zc_tls13(rpc, crypto,
						 rec_offset + rec_len);
		else if (unlikely(type != 0x17))
			ret = -EBADMSG;
		if (unlikely(ret))
			goto out;
	}

	smt_sw_rx_done(rpc, rec_offset);
	*delivered = dst != sg;
	ret = 0;
out:
	if (ret == -EBADMSG)
		INC_METRIC(smt_decrypt_errors, 1);
	smt_sw_push_crypto(sw_ctx, crypto);
	return ret;
}
