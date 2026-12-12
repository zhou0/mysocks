//
//  crypt.c
//  shadowsocks-libuv
//
//  Created by Cube on 14/11/9.
//  Copyright (c) 2014年 Cube. All rights reserved.
//
/*
 * File:   cipher-wolfssl.c
 * Author: lizhou
 *
 * Created on 2017年3月26日, 下午 3:54
 */

#include <string.h>
/* Byte-order helpers (htons/ntohs). MSVC has no arpa/inet.h; on Windows
 * they live in winsock2.h, which is safe to include here because it comes
 * before anything that might pull in windows.h. */
#if defined(_WIN32)
#include <winsock2.h>
#else
#include <arpa/inet.h>
#endif
#include "defs.h"
#include "cipher-wolfssl.h"

extern server_config config;
cipher_t cipher;

/* HMAC-SHA1 (RFC 2104), built directly on wc_Sha because this wolfSSL build
 * ships neither HKDF nor a usable HMAC configuration. Supports keys longer
 * than the 64-byte block by hashing them first, per the RFC. */
static void hmac_sha1(const unsigned char *key, size_t keyl,
                      const unsigned char *data, size_t datal,
                      unsigned char out[20])
{
    unsigned char k[64];          /* HMAC-SHA1 block size. */
    unsigned char ipad[64];
    unsigned char opad[64];
    unsigned char inner[20];      /* H(K^opad || H(K^ipad || data)) */
    Sha sha;
    unsigned int i;

    memset(k, 0, sizeof (k));
    if (keyl > sizeof (k))
    {
        /* Keys longer than the block size are replaced by their digest. */
        wc_InitSha(&sha);
        wc_ShaUpdate(&sha, key, (word32) keyl);
        wc_ShaFinal(&sha, k);
    }
    else
    {
        memcpy(k, key, keyl);
    }

    for (i = 0; i < 64; i++)
    {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }

    /* Inner hash: H(K^ipad || data). */
    wc_InitSha(&sha);
    wc_ShaUpdate(&sha, ipad, 64);
    wc_ShaUpdate(&sha, data, (word32) datal);
    wc_ShaFinal(&sha, inner);

    /* Outer hash: H(K^opad || inner). */
    wc_InitSha(&sha);
    wc_ShaUpdate(&sha, opad, 64);
    wc_ShaUpdate(&sha, inner, 20);
    wc_ShaFinal(&sha, out);
}

/* HKDF-SHA1 (RFC 5869): extract-then-expand. The shadowsocks AEAD subkey is
 * 32 bytes, so expansion never needs more than two blocks (ceil(32/20) = 2);
 * the 64-byte scratch buffer covers T(i-1) || info || counter for that case. */
static void hkdf_sha1(const unsigned char *ikm, size_t ikml,
                      const unsigned char *salt, size_t saltl,
                      const char *info, size_t infol,
                      unsigned char *out, size_t outl)
{
    unsigned char prk[20];        /* Pseudorandom key from the extract step. */
    unsigned char t[20];          /* T(i), chained into the next block. */
    unsigned char msg[64];
    size_t ml;
    size_t done = 0;
    unsigned int i;
    unsigned int n = 1;

    /* Extract: PRK = HMAC-SHA1(salt, IKM). The salt is always the 32-byte
     * session salt here, never empty. */
    hmac_sha1(salt, saltl, ikm, ikml, prk);

    /* Expand: T(0) = empty; T(i) = HMAC-SHA1(PRK, T(i-1) || info || i);
     * output is the first outl bytes of T(1) || T(2) || ... */
    while (done < outl)
    {
        ml = 0;
        if (n > 1)
        {
            memcpy(msg, t, 20);
            ml = 20;
        }
        memcpy(msg + ml, info, infol);
        ml += infol;
        msg[ml++] = (unsigned char) n;
        hmac_sha1(prk, 20, msg, ml, t);
        for (i = 0; i < 20 && done < outl; i++)
        {
            out[done++] = t[i];
        }
        n++;
    }
}

/* shadowsocks AEAD subkey derivation (shadowsocks.org AEAD spec):
 * subkey = HKDF-SHA1(key, salt, "ss-subkey"), one per direction,
 * keyed by the 32-byte random salt that opens each data stream. */
static void derive_subkey(uint8_t *sub_key, const uint8_t *key, size_t keyl,
                          const uint8_t *salt, size_t saltl)
{
    hkdf_sha1(key, keyl, salt, saltl, "ss-subkey", 9, sub_key, keyl);
}

void initialize_cipher()
{
//    wolfSSL_Init();

    //    cipher_t * cipher = calloc(1, sizeof (cipher_t));
    //cipher.encrypt.init = 0;
    //cipher.decrypt.init = 0;
    pr_info("%s %s", __FUNCTION__, config.method);
    if (strcmp(config.method, "rc4-md5") == 0)
    {
        config.method = "rc4";
    }
    if (strcmp(config.method, "rc4") == 0)
    {
        cipher.keyl = 16;
        cipher.ivl = 16;
        cipher.key = malloc(cipher.keyl);
        bytes_to_key((uint8_t *) config.password, (int) strlen(config.password), cipher.key, 0);
        cipher.encrypt.iv = malloc(cipher.ivl);
        cipher.decrypt.iv = malloc(cipher.ivl);
    }
    else if (strcmp(config.method, "aes-128-cfb") == 0 || strcmp(config.method, "aes-128-ctr") == 0 || strcmp(config.method, "aes-128-gcm") == 0)
    {
        cipher.keyl = 16;
        cipher.ivl = 16;
        cipher.key = malloc(cipher.keyl);
        bytes_to_key((uint8_t *) config.password, (int) strlen(config.password), cipher.key, 0);
        cipher.encrypt.iv = malloc(cipher.ivl);
        cipher.decrypt.iv = malloc(cipher.ivl);
    }
    else if (strcmp(config.method, "aes-192-cfb") == 0 || strcmp(config.method, "aes-192-ctr") == 0 || strcmp(config.method, "aes-192-gcm") == 0)
    {
        cipher.keyl = 24;
        cipher.ivl = 16;
        cipher.key = malloc(cipher.keyl);
        bytes_to_key((uint8_t *) config.password, (int) strlen(config.password), cipher.key, 0);
        cipher.encrypt.iv = malloc(cipher.ivl);
        cipher.decrypt.iv = malloc(cipher.ivl);
    }
    else if (strcmp(config.method, "aes-256-cfb") == 0 || strcmp(config.method, "aes-256-ctr") == 0 || strcmp(config.method, "aes-256-gcm") == 0)
    {
        cipher.keyl = 32;
        cipher.ivl = 16;
        cipher.key = malloc(cipher.keyl);
        bytes_to_key((uint8_t *) config.password, (int) strlen(config.password), cipher.key, 0);
        cipher.encrypt.iv = malloc(cipher.ivl);
        cipher.decrypt.iv = malloc(cipher.ivl);
    }
    else if (strcmp(config.method, "camellia-128-cfb") == 0)
    {
        cipher.keyl = 16;
        cipher.ivl = 16;
        cipher.key = malloc(cipher.keyl);
        bytes_to_key((uint8_t *) config.password, (int) strlen(config.password), cipher.key, 0);
        cipher.encrypt.iv = malloc(cipher.ivl);
        cipher.decrypt.iv = malloc(cipher.ivl);
    }
    else if (strcmp(config.method, "camellia-192-cfb") == 0)
    {
        cipher.keyl = 24;
        cipher.ivl = 16;
        cipher.key = malloc(cipher.keyl);
        bytes_to_key((uint8_t *) config.password, (int) strlen(config.password), cipher.key, 0);
        cipher.encrypt.iv = malloc(cipher.ivl);
        cipher.decrypt.iv = malloc(cipher.ivl);
    }
    else if (strcmp(config.method, "camellia-256-cfb") == 0)
    {
        cipher.keyl = 32;
        cipher.ivl = 16;
        cipher.key = malloc(cipher.keyl);
        bytes_to_key((uint8_t *) config.password, (int) strlen(config.password), cipher.key, 0);
        cipher.encrypt.iv = malloc(cipher.ivl);
        cipher.decrypt.iv = malloc(cipher.ivl);
    }
    else if (strcmp(config.method, "chacha20-ietf") == 0)
    {
        cipher.keyl = 32;
        cipher.ivl = 12;
        cipher.key = malloc(cipher.keyl);
        bytes_to_key((uint8_t *) config.password, (int) strlen(config.password), cipher.key, 0);
        cipher.encrypt.iv = malloc(cipher.ivl);
        cipher.decrypt.iv = malloc(cipher.ivl);
    }
    else if (strcmp(config.method, "chacha20-ietf-poly1305") == 0)
    {
        cipher.keyl = 32;
        /* For AEAD methods the "IV" slot carries the 32-byte random salt
         * that opens each data stream; the subkey is derived from it. */
        cipher.ivl = 32;
        cipher.key = malloc(cipher.keyl);
        bytes_to_key((uint8_t *) config.password, (int) strlen(config.password), cipher.key, 0);
        cipher.encrypt.iv = malloc(cipher.ivl);
        cipher.decrypt.iv = malloc(cipher.ivl);
        /* Per-direction subkeys: HKDF-SHA1(key, salt, "ss-subkey"),
         * filled in when the salt of each stream becomes known. */
        cipher.encrypt.sub_key = malloc(cipher.keyl);
        cipher.decrypt.sub_key = malloc(cipher.keyl);
    }
    else if (strcmp(config.method, "hc128") == 0)
    {
        cipher.keyl = 16;
        cipher.ivl = 16;
        cipher.key = malloc(cipher.keyl);
        bytes_to_key((uint8_t *) config.password, (int) strlen(config.password), cipher.key, 0);
        cipher.encrypt.iv = malloc(cipher.ivl);
        cipher.decrypt.iv = malloc(cipher.ivl);
    }
    else if (strcmp(config.method, "rabbit") == 0)
    {
        cipher.keyl = 16;
        cipher.ivl = 8;
        cipher.key = malloc(cipher.keyl);
        bytes_to_key((uint8_t *) config.password, (int) strlen(config.password), cipher.key, 0);
        cipher.encrypt.iv = malloc(cipher.ivl);
        cipher.decrypt.iv = malloc(cipher.ivl);
    }
    else
    {
        pr_err("%s is not supported.", config.method);
	cleanup_cipher();
        exit(1);
    }
    //    return cipher;
}
/*
cipher_t * create_cipher()
{
  cipher_t * cipherptr       = calloc(1, sizeof(cipher_t));
  EVP_CIPHER_CTX_init(&cipherptr->encrypt.ctx);
  EVP_CIPHER_CTX_init(&cipherptr->decrypt.ctx);
  return cipherptr;
}
 */

/*
void destroy_cipher(cipher_t * cipher) {
    if (!cipher) return;
 //   if (cipher->key) free(cipher->key);
    free(cipher);
}
 */

#if defined(_WIN32)
/* Microsoft Windows. ------------------------------ */
void cipher_encrypt(conn* c, ULONG * encryptl,
                    const char * plain, size_t plainl)
#else
void cipher_encrypt(conn* c, size_t * encryptl,
                    const char * plain, size_t plainl)
#endif
{
    uint8_t *dst;
    ASSERT( plain == c->t.buf);
    //    pr_info("%s %lu", __FUNCTION__, plainl);
    //    cipher_t * cipher = shadow->cipher;
    //unsigned char * encrypt = 0;

//    uint8_t * plainptr;
    // if (!cipher.encrypt.init) {
    if (c->request_length)
    {
        int ret;
        size_t prepend;
//        uint8_t * src, * ptr;

        //shadow->cipher->encrypt.iv = malloc(ivl);

//        RAND_bytes(cipher.encrypt.iv, cipher.ivl);
        WC_RNG rng;
        wc_InitRng(&rng);
        wc_RNG_GenerateBlock(&rng, cipher.encrypt.iv, (word32)cipher.ivl);
        wc_FreeRng(&rng);
        /*
        #if defined(NDEBUG)
        #else
                dump("IV", cipher.encrypt.iv, cipher.ivl);
        #endif
         */

        if (strcmp(config.method, "rc4") == 0 || strcmp(config.method, "rc4-md5") == 0)
        {
            /* ARC4 is a compile-time option of the wolfSSL library
             * (WOLFSSL_ARC4). Its header always declares the API, but a
             * library built without the option (e.g. the MSYS2 pacman
             * package used by CI) does not contain the symbols, so the
             * calls must be compiled out. Kill the connection instead of
             * falling through: an rc4 method cannot be honoured. */
#if defined(WOLFSSL_ARC4)
            unsigned char *true_key = malloc(MD5_DIGEST_LENGTH);
            create_key(cipher.encrypt.iv, (int)cipher.ivl, true_key);
            wc_Arc4SetKey(&cipher.encrypt.arc4, true_key, (word32)cipher.keyl);
            free(true_key);
#else
            pr_err("%s: wolfSSL build lacks ARC4 support, rc4 unavailable",
                   __FUNCTION__);
            do_kill(c->client);
            return;
#endif
        }
        else if (strcmp(config.method, "aes-128-ctr") == 0 || strcmp(config.method, "aes-192-ctr") == 0 || strcmp(config.method, "aes-256-ctr") == 0)
        {
            /* CTR mode needs wolfSSL's "direct" AES key-setting API (macro
             * WOLFSSL_AES_DIRECT) and its CTR driver (WOLFSSL_AES_COUNTER).
             * Both are compile-time options of the wolfSSL library: the
             * Dockerfile's own build enables them, but prebuilt distro /
             * package-manager builds (e.g. the MSYS2 pacman package used by
             * CI) may not. When absent the functions are not even declared,
             * so the calls must be compiled out; rather than falling back to
             * silently transmitting plaintext (the pre-existing pattern for
             * hc128/rabbit), kill the connection immediately: an aes-*-ctr
             * method cannot be honoured by this binary. */
#if defined(WOLFSSL_AES_DIRECT) && defined(WOLFSSL_AES_COUNTER)
            wc_AesSetKeyDirect(&cipher.encrypt.aes, cipher.key, (word32)cipher.keyl, cipher.encrypt.iv, AES_ENCRYPTION);
#else
            pr_err("%s: wolfSSL build lacks AES direct/CTR support, "
                   "aes-*-ctr unavailable", __FUNCTION__);
            do_kill(c->client);
            return;
#endif
        }
        else if (strcmp(config.method, "chacha20-ietf-poly1305") == 0)
        {
            /* First packet on the outgoing stream: the random salt has just
             * been generated, derive the sending subkey from it. The chunk
             * nonce then starts at zero and increments per chunk (spec). */
            derive_subkey(cipher.encrypt.sub_key, cipher.key, cipher.keyl,
                          cipher.encrypt.iv, cipher.ivl);
            memset(c->nonce, 0, 12);
        }
        else if (strcmp(config.method, "hc128") == 0)
        {
#if defined(HAVE_HC128) || defined(WOLFSSL_HC128)
            wc_Hc128_SetKey(&cipher.encrypt.hc128, cipher.key, cipher.encrypt.iv);
#endif
        }
        else if (strcmp(config.method, "rabbit") == 0)
        {
#if defined(HAVE_RABBIT) || defined(WOLFSSL_RABBIT)
            wc_RabbitSetKey(&cipher.encrypt.rabbit, cipher.key, cipher.encrypt.iv);
#endif
        }
        else if (strcmp(config.method, "chacha20-ietf") == 0)
        {
            /* Key the stream once per connection with the master key. The
             * IV / block counter are (re)set in the common processing
             * section below on every call, derived from the byte offset
             * c->counter, so the keystream position is always explicit. */
            wc_Chacha_SetKey(&cipher.encrypt.chacha, cipher.key, (word32)cipher.keyl);
        }

        prepend = c->request_length - 3;
        /* do_req_parse() caps request_length at sizeof(request) (262), so
         * prepend + plainl never overflows the t.buf read buffer. */
        ASSERT(prepend + plainl <= sizeof (c->t.buf));

        memcpy(c->process_text, cipher.encrypt.iv, cipher.ivl);
        memcpy(c->t.buf + prepend, plain, plainl);
        memcpy(c->t.buf, c->request + 3, prepend);
        plainl += prepend;

        *encryptl = cipher.ivl + plainl;
        dst = (uint8_t *) c->process_text + cipher.ivl;
        c->request_length = 0;
    }
    else
    {
        //        pr_info("%s",__FUNCTION__);

        *encryptl = plainl;
        dst = (uint8_t *) c->process_text;
    }
    c->process_len = *encryptl;

    if (strcmp(config.method, "rc4") == 0 || strcmp(config.method, "rc4-md5") == 0)
    {
        /* Compile-out guard mirroring the key-set site above: without
         * WOLFSSL_ARC4 in the linked wolfSSL the rc4/rc4-md5 methods are
         * unavailable. Unreachable in practice - the first-packet key-set
         * site already killed the connection - but never fall through to
         * transmitting unencrypted bytes. */
#if defined(WOLFSSL_ARC4)
        wc_Arc4Process(&cipher.encrypt.arc4, dst, (const byte *)c->t.buf, (word32)plainl);
#else
        do_kill(c->client);
        return;
#endif
    }
    else if (strcmp(config.method, "aes-128-ctr") == 0 || strcmp(config.method, "aes-192-ctr") == 0 || strcmp(config.method, "aes-256-ctr") == 0)
    {
        /* Compile-out guard, mirroring the key-set site above: a wolfSSL
         * without WOLFSSL_AES_DIRECT/WOLFSSL_AES_COUNTER offers no aes-*-ctr
         * support. Unreachable in practice - the first-packet key-set site
         * already killed the connection - but kept so this dispatch can
         * never transmit plaintext if it were reached anyway. */
#if defined(WOLFSSL_AES_DIRECT) && defined(WOLFSSL_AES_COUNTER)
        wc_AesCtrEncrypt(&cipher.encrypt.aes, dst, (const byte *)c->t.buf, (word32)plainl);
#else
        do_kill(c->client);
        return;
#endif
    }
    else if (strcmp(config.method, "chacha20-ietf-poly1305") == 0)
    {
        /* AEAD chunk framing: [2-byte encrypted length][16-byte tag]
         * [payload][16-byte tag], each part sealed with the per-direction
         * subkey and the incrementing 12-byte nonce. */
        unsigned char length_plain[2];
        unsigned int process_total = 0;
        *(uint16_t *)length_plain = htons(plainl);
        /* Length chunk: ciphertext goes to dst[0..2), tag to dst[2..18). */
        wc_ChaCha20Poly1305_Encrypt(cipher.encrypt.sub_key, c->nonce, 0, 0,
                                    length_plain, 2, dst, dst + 2);
        increment_nonce(c->nonce);
        process_total += 18;
        /* Payload chunk: ciphertext to dst+18, tag right behind it. */
        wc_ChaCha20Poly1305_Encrypt(cipher.encrypt.sub_key, c->nonce, 0, 0,
                                    (const byte *)c->t.buf, (word32)plainl,
                                    dst + 18, dst + 18 + plainl);
        increment_nonce(c->nonce);
        process_total += (plainl + 16);
        *encryptl += 34; // 2 length + 16 tag + 16 tag
        c->process_len = *encryptl;

    }
    else if (strcmp(config.method, "hc128") == 0)
    {
#if defined(HAVE_HC128) || defined(WOLFSSL_HC128)
        wc_Hc128_Process(&cipher.encrypt.hc128, dst, (const byte *)c->t.buf, (word32)plainl);
#endif
    }
    else if (strcmp(config.method, "rabbit") == 0)
    {
#if defined(HAVE_RABBIT) || defined(WOLFSSL_RABBIT)
        wc_RabbitProcess(&cipher.encrypt.rabbit, dst, (const byte *)c->t.buf, (word32)plainl);
#endif
    }
    else if (strcmp(config.method, "chacha20-ietf") == 0)
    {
        /* wolfSSL's wc_Chacha_Process() has no partial-block state: every
         * call generates whole 64-byte blocks from the current counter and
         * discards the tail of the last block when the message is not a
         * multiple of 64. Chaining calls directly (the old code keyed once
         * and just called Process) therefore skips keystream bytes at every
         * partial-block boundary and desyncs from the peer. Use the same
         * stateless scheme as the decrypt side instead: re-derive the IV
         * with the block counter taken from the byte offset c->counter, and
         * pad the input up to the block boundary so the keystream is
         * consumed from exactly the right position. */
        int padding = c->counter % SODIUM_BLOCK_SIZE;
        wc_Chacha_SetIV(&cipher.encrypt.chacha, cipher.encrypt.iv,
                        c->counter / SODIUM_BLOCK_SIZE);
        if (padding)
        {
            /* Re-align to the block boundary: shift the plaintext up,
             * zero-fill the gap, encrypt padding + plainl in one run, then
             * strip the padded head off the output. memmove is required for
             * both shifts: source and destination alias inside the same
             * buffer. The buffers are sized for plainl + padding (see the
             * t.buf and process_text comments in defs.h). */
            memmove(c->t.buf + padding, c->t.buf, plainl);
            memset(c->t.buf, 0, padding);
            wc_Chacha_Process(&cipher.encrypt.chacha, dst, c->t.buf,
                              (word32) (padding + plainl));
            memmove(dst, dst + padding, plainl);
        }
        else
        {
            wc_Chacha_Process(&cipher.encrypt.chacha, dst, c->t.buf,
                              (word32) plainl);
        }
        /* Advance the stream position; the next call resumes at this exact
         * keystream byte. */
        c->counter += plainl;
    }

}

#if defined(_WIN32)
/* Microsoft Windows. ------------------------------ */
void cipher_decrypt(conn *c, ULONG * plainl, const char * encrypt, size_t encryptl)
#else
void cipher_decrypt(conn *c, size_t * plainl, const char * encrypt, size_t encryptl)
#endif
{
    uint8_t * src;
    ASSERT(encrypt == c->t.buf);
    //pr_info("%s %u %lu", __FUNCTION__, __LINE__,encryptl);
    //if (!cipher.decrypt.init) {
    //if (!c->init) {

    if (c->request_length < cipher.ivl)
    {
//        c->request.base = malloc(cipher.ivl);
        if ( c->request_length + encryptl < cipher.ivl )
        {

            memcpy(c->request + c->request_length, encrypt, encryptl);
            c->request_length += encryptl;
//            c->process_text = 0;
//            c->process_len = 0;
            return;
        }
        else
        {
            memcpy(cipher.decrypt.iv,c->request,c->request_length);
            //     int ivl;
            //        uint8_t * iv = malloc(ivl);
//        cipher.decrypt.iv.base = malloc(cipher.decrypt.iv.len);
            memcpy(cipher.decrypt.iv + c->request_length, encrypt, cipher.ivl - c->request_length);
#if defined(NDEBUG)
#else
            dump("Decryption IV",cipher.decrypt.iv,(unsigned int)cipher.ivl);
#endif
            if (strcmp(config.method, "rc4") == 0 || strcmp(config.method, "rc4-md5") == 0)
            {
                /* Same WOLFSSL_ARC4 compile-out guard as the encrypt side:
                 * package-manager wolfSSL builds may omit ARC4 entirely,
                 * leaving the functions undeclared-free but the symbols
                 * missing, so kill the connection rather than continue with
                 * an unkeyed context. process_len is zeroed first,
                 * mirroring the overflow guard below. */
#if defined(WOLFSSL_ARC4)
                unsigned char *true_key = malloc(MD5_DIGEST_LENGTH);
                create_key(cipher.decrypt.iv, (int)cipher.ivl,true_key);
                wc_Arc4SetKey(&cipher.decrypt.arc4,true_key , (word32)cipher.keyl);
                free(true_key);
#else
                c->process_len = 0;
                pr_err("%s: wolfSSL build lacks ARC4 support, rc4 unavailable",
                       __FUNCTION__);
                do_kill(c->client);
                return;
#endif
            }
            else if (strcmp(config.method, "aes-128-ctr") == 0 || strcmp(config.method, "aes-192-ctr") == 0 || strcmp(config.method, "aes-256-ctr") == 0)
            {
                /* Same compile-out guard as the encrypt side: without
                 * WOLFSSL_AES_DIRECT/WOLFSSL_AES_COUNTER in the linked
                 * wolfSSL (package-manager builds may omit them) the
                 * functions are undeclared, so kill the connection instead
                 * of leaving the AES context unkeyed. process_len is zeroed
                 * first, mirroring the overflow guard below. */
#if defined(WOLFSSL_AES_DIRECT) && defined(WOLFSSL_AES_COUNTER)
                wc_AesSetKeyDirect(&cipher.decrypt.aes, cipher.key, (word32)cipher.keyl, cipher.decrypt.iv, AES_ENCRYPTION);
#else
                c->process_len = 0;
                pr_err("%s: wolfSSL build lacks AES direct/CTR support, "
                       "aes-*-ctr unavailable", __FUNCTION__);
                do_kill(c->client);
                return;
#endif
            }
            else if (strcmp(config.method, "chacha20-ietf-poly1305") == 0)
            {
                /* First packet on the incoming stream: the accumulated
                 * 32-byte salt is now complete, derive the receiving
                 * subkey from it. Nonce starts at zero (spec) and is
                 * incremented after every chunk by the decrypt loop. */
                derive_subkey(cipher.decrypt.sub_key, cipher.key, cipher.keyl,
                              cipher.decrypt.iv, cipher.ivl);
                memset(c->nonce, 0, 12);
            }
            else if (strcmp(config.method, "hc128") == 0)
            {
#if defined(HAVE_HC128) || defined(WOLFSSL_HC128)
                wc_Hc128_SetKey(&cipher.decrypt.hc128, cipher.key, cipher.decrypt.iv);
#endif
            }
            else if (strcmp(config.method, "rabbit") == 0)
            {
#if defined(HAVE_RABBIT) || defined(WOLFSSL_RABBIT)
                wc_RabbitSetKey(&cipher.decrypt.rabbit, cipher.key, cipher.decrypt.iv);
#endif
            }
            else if (strcmp(config.method, "chacha20-ietf") == 0)
            {
                wc_Chacha_SetKey(&cipher.decrypt.chacha, cipher.key, (word32)cipher.keyl);
                wc_Chacha_SetIV(&cipher.decrypt.chacha, cipher.decrypt.iv, 0);
            }

            *plainl = encryptl - cipher.ivl + c->request_length;
            src = (uint8_t *) encrypt + cipher.ivl - c->request_length;
            memcpy(c->request, cipher.decrypt.iv, cipher.ivl);
            c->request_length = cipher.ivl;
        }
    }
    else
    {
        *plainl = encryptl;
        src = (uint8_t *) encrypt;
    }

    if (strcmp(config.method, "rc4") == 0 || strcmp(config.method, "rc4-md5") == 0)
    {
        /* Compile-out guard mirroring the decrypt key-set site above;
         * unreachable in practice because the key-set site kills the
         * connection first, but never leave the payload unprocessed. */
#if defined(WOLFSSL_ARC4)
        c->process_len = *plainl;
        wc_Arc4Process(&cipher.decrypt.arc4, c->process_text, src, (word32)*plainl);
#else
        c->process_len = 0;
        do_kill(c->client);
        return;
#endif
    }
    else if (strcmp(config.method, "aes-128-ctr") == 0 || strcmp(config.method, "aes-192-ctr") == 0 || strcmp(config.method, "aes-256-ctr") == 0)
    {
        /* Compile-out guard mirroring the decrypt key-set site above;
         * unreachable in practice because the key-set site kills the
         * connection first, but never leave the payload unprocessed. */
#if defined(WOLFSSL_AES_DIRECT) && defined(WOLFSSL_AES_COUNTER)
        c->process_len = *plainl;
        wc_AesCtrEncrypt(&cipher.decrypt.aes, c->process_text, src, (word32)*plainl);
#else
        c->process_len = 0;
        do_kill(c->client);
        return;
#endif
    }
    else if (strcmp(config.method, "chacha20-ietf") == 0)
    {
        int padding = c->counter % SODIUM_BLOCK_SIZE;
        wc_Chacha_SetIV(&cipher.decrypt.chacha, cipher.decrypt.iv, c->counter / SODIUM_BLOCK_SIZE);
        if (padding)
        {
            /* Re-align to the block boundary: shift the ciphertext up by
             * the padding bytes so the whole run decrypts in one call.
             * memmove is required because src aliases c->t.buf. */
            memmove(c->t.buf + padding, src,*plainl);
            memset(c->t.buf,0,padding);
            wc_Chacha_Process(&cipher.decrypt.chacha, c->process_text, c->t.buf, padding + *plainl);
            /* Strip the decrypted padding. Source and destination overlap
             * inside process_text, so this must be memmove -- memcpy with
             * overlapping regions is undefined behavior. */
            memmove(c->process_text, c->process_text + padding, *plainl);
        }
        else
        {
            wc_Chacha_Process(&cipher.decrypt.chacha, c->process_text, src, *plainl);
        }
        c->counter += *plainl;
#if defined(NDEBUG)
#else
        pr_info("%s %u",__FUNCTION__,c->counter);
#endif
    }
    else if (strcmp(config.method, "chacha20-ietf-poly1305") == 0)
    {
        unsigned int process_total = 0;
        //pr_info("%s %u %lu",__FUNCTION__,__LINE__,c->half_done);
        //pr_info("%s %u %u",__FUNCTION__,__LINE__,(unsigned int)*plainl);
        //pr_info("%s %u %u",__FUNCTION__,__LINE__,(unsigned int)c->partial_cipherl);
        /* Reassembly buffer overflow guard. A hostile server can advertise
         * chunk lengths up to 0x3FFF and drip-feed bytes; without this check
         * the appends below would eventually run past partial_cipher. */
        if (c->partial_cipherl + *plainl > sizeof (c->partial_cipher))
        {
            pr_err("%s: too much pending ciphertext (%u + %lu > %u)",
                   __FUNCTION__,
                   c->partial_cipherl,
                   (unsigned long) *plainl,
                   (unsigned int) sizeof (c->partial_cipher));
            c->process_len = 0;
            do_kill(c->client);
            return;
        }
        memcpy(c->partial_cipher + c->partial_cipherl, src,*plainl);
        c->partial_cipherl += *plainl;
        //pr_info("%s %u %u",__FUNCTION__,__LINE__,(unsigned int)c->partial_cipherl);
        while ( c->partial_cipherl >0)
        {
//	    pr_info("%s %u %u",__FUNCTION__,__LINE__,(unsigned int)c->partial_cipherl);
//            c->partial_cipher = realloc(c->partial_cipher,c->partial_cipherl + *plainl);
            if (c->partial_cipherl   < 35)
            {
                c->process_len = 0;
                break;
            }
            else
            {
//#if defined(NDEBUG)
//#else
//                dump("CHUNK RECEIVED",c->partial_cipher,c->partial_cipherl);
//#endif
                if(!c->half_done)
                {
                    int ret;
                    unsigned char length_plain[2];
                    ret = wc_ChaCha20Poly1305_Decrypt(cipher.decrypt.sub_key, c->nonce, 0, 0,c->partial_cipher, CHUNK_SIZE_LEN, c->partial_cipher + CHUNK_SIZE_LEN, length_plain);

                    if(ret == MAC_CMP_FAILED_E) {
                        pr_err("%s:error during authentication",__FUNCTION__);
                        do_kill(c->client);
                    } else if( ret != 0) {
                        pr_err("%s:error with function arguments",__FUNCTION__);
                        do_kill(c->client);
                    }
                    else
                    {
                        unsigned int cipher_length;
                        increment_nonce(c->nonce);
//#if defined(NDEBUG)
//#else
//                        dump("NONCE",c->nonce,12);
//#endif
                        cipher_length = ntohs(*(uint16_t *)length_plain);
#if defined(NDEBUG)
#else
                        pr_info("%s %u %u",__FUNCTION__,__LINE__,cipher_length);
#endif
                        cipher_length = cipher_length & CHUNK_SIZE_MASK;
                        if (c->partial_cipherl < cipher_length + 34 )
                        {
                            c->half_done = 1;
                            c->payload_length = cipher_length;
                            //pr_info("%s %u %lu",__FUNCTION__,__LINE__,c->payload_length);
                            //c->process_len = 0;
                            break;
                        }
                        else
                        {
                            ret = wc_ChaCha20Poly1305_Decrypt(cipher.decrypt.sub_key, c->nonce, 0, 0,c->partial_cipher + 18, cipher_length, c->partial_cipher + 18 + cipher_length , c->process_text + process_total);
                            if(ret == MAC_CMP_FAILED_E) {
                                pr_err("%s:error during authentication",__FUNCTION__);
                                do_kill(c->client);
                            } else if( ret != 0) {
                                pr_err("%s:error with function arguments",__FUNCTION__);
                                do_kill(c->client);
                            }
                            else
                            {
                                increment_nonce(c->nonce);
//#if defined(NDEBUG)
//#else
//                                dump("NONCE",c->nonce,12);
//#endif
                                process_total += cipher_length;
//                                c->half_done = 0;
//                                c->payload_length = 0;
                                ASSERT(c->partial_cipherl >= cipher_length + 34);
                                c->partial_cipherl -= (cipher_length + 34);
                                //pr_info("%s %u %u",__FUNCTION__,__LINE__,c->partial_cipherl);
//                                c->partial_cipher = realloc(c->partial_cipher + cipher_length + 34, c->partial_cipherl);
                                if (c->partial_cipherl !=0)
                                {
                                    memmove(c->partial_cipher,c->partial_cipher + cipher_length + 34, c->partial_cipherl);
//				    memset(c->partial_cipher + c->partial_cipherl,0, 2048 - c->partial_cipherl );
                                }
                            }
                        }
                    }
                }
                else
                {
//#if defined(NDEBUG)
//#else
//                    pr_info("%s %u %u",__FUNCTION__,__LINE__,c->partial_cipherl);
//#endif
                    if (c->partial_cipherl < c->payload_length + 34 )
                    {
//                        c->half_done = 1;
//                        c->payload_length = cipher_length;
                        //c->process_len = 0;
                        break;
                    }
                    else
                    {
//#if defined(NDEBUG)
//#else
//                        dump("NONCE",c->nonce,12);
//#endif
                        //pr_info("%s %u %lu",__FUNCTION__,__LINE__,c->payload_length);
                        //pr_info("%s %u %lu",__FUNCTION__,__LINE__,process_total);
                        int ret;
                        ret = wc_ChaCha20Poly1305_Decrypt(cipher.decrypt.sub_key, c->nonce, 0, 0,c->partial_cipher + 18, c->payload_length, c->partial_cipher + 18 + c->payload_length , c->process_text + process_total);
                        if(ret == MAC_CMP_FAILED_E)
                        {
                            pr_err("%s:error during authentication",__FUNCTION__);
                            do_kill(c->client);
                        }
                        else if( ret != 0)
                        {
                            pr_err("%s:error with function arguments",__FUNCTION__);
                            do_kill(c->client);
                        }
                        else
                        {
                            increment_nonce(c->nonce);
//#if defined(NDEBUG)
//#else
//                            dump("NONCE",c->nonce,12);
//#endif
                            process_total += c->payload_length;

                            ASSERT(c->partial_cipherl >= c->payload_length + 34);
                            c->partial_cipherl -= (c->payload_length + 34);
                            if (c->partial_cipherl !=0)
                            {
//                            c->partial_cipher = realloc(c->partial_cipher + c->payload_length + 34, c->partial_cipherl);
                                memmove(c->partial_cipher,c->partial_cipher + c->payload_length + 34, c->partial_cipherl);
                            }
                            c->payload_length = 0;
                            c->half_done = 0;
//			    c->process_len = process_total;
                        }
                    }
                }
            }
        }
        c->process_len = process_total;
//	pr_info("%s %u %lu",__FUNCTION__,__LINE__,c->process_len);
    }
    else if (strcmp(config.method, "hc128") == 0)
    {
#if defined(HAVE_HC128) || defined(WOLFSSL_HC128)
        c->process_len = *plainl;
        wc_Hc128_Process(&cipher.decrypt.hc128, c->process_text, src, (word32)*plainl);
#endif
    }
    else if (strcmp(config.method, "rabbit") == 0)
    {
#if defined(HAVE_RABBIT) || defined(WOLFSSL_RABBIT)
        c->process_len = *plainl;
        wc_RabbitProcess(&cipher.decrypt.rabbit, c->process_text, src, (word32)*plainl);
#endif
    }
    else if (strcmp(config.method,"aes-128-gcm") == 0 || strcmp(config.method,"aes-192-gcm") == 0 || strcmp(config.method,"aes-256-gcm") == 0)
    {
        unsigned int process_total = 0;
        //pr_info("%s %u %lu",__FUNCTION__,__LINE__,c->half_done);
        pr_info("%s %u %u",__FUNCTION__,__LINE__,(unsigned int)c->partial_cipherl);
        pr_info("%s %u %u",__FUNCTION__,__LINE__,(unsigned int)*plainl);
        /* Reassembly buffer overflow guard, same as the chacha20-ietf-
         * poly1305 branch above: never let pending ciphertext exceed the
         * fixed partial_cipher buffer, kill the session if it would. */
        if (c->partial_cipherl + *plainl > sizeof (c->partial_cipher))
        {
            pr_err("%s: too much pending ciphertext (%u + %lu > %u)",
                   __FUNCTION__,
                   c->partial_cipherl,
                   (unsigned long) *plainl,
                   (unsigned int) sizeof (c->partial_cipher));
            c->process_len = 0;
            do_kill(c->client);
            return;
        }
        memcpy(c->partial_cipher + c->partial_cipherl, src,*plainl);
        c->partial_cipherl += *plainl;
        //pr_info("%s %u %u",__FUNCTION__,__LINE__,(unsigned int)c->partial_cipherl);
        while ( c->partial_cipherl >0)
        {
//	    pr_info("%s %u %u",__FUNCTION__,__LINE__,(unsigned int)c->partial_cipherl);
//            c->partial_cipher = realloc(c->partial_cipher,c->partial_cipherl + *plainl);
            if (c->partial_cipherl   < 35)
            {
                c->process_len = 0;
                break;
            }
            else
            {
//#if defined(NDEBUG)
//#else
//                dump("CHUNK RECEIVED",c->partial_cipher,c->partial_cipherl);
//#endif
                if(!c->half_done)
                {
                    int ret;
                    unsigned char length_plain[2];
                    ret = wc_AesGcmDecrypt(&cipher.decrypt.aes,length_plain,c->partial_cipher,CHUNK_SIZE_LEN,c->nonce, 12,c->partial_cipher + CHUNK_SIZE_LEN,16,0, 0);

                    if(ret == AES_GCM_AUTH_E) {
                        pr_err("%s:error during authentication",__FUNCTION__);
                        do_kill(c->client);
                    }
                    else
                    {
                        unsigned int cipher_length;
                        increment_nonce(c->nonce);
//#if defined(NDEBUG)
//#else
//                        dump("NONCE",c->nonce,12);
//#endif
                        cipher_length = ntohs(*(uint16_t *)length_plain);
#if defined(NDEBUG)
#else
                        pr_info("%s %u %u",__FUNCTION__,__LINE__,cipher_length);
#endif
                        cipher_length = cipher_length & CHUNK_SIZE_MASK;
                        if (c->partial_cipherl < cipher_length + 34 )
                        {
                            c->half_done = 1;
                            c->payload_length = cipher_length;
                            //pr_info("%s %u %lu",__FUNCTION__,__LINE__,c->payload_length);
                            //c->process_len = 0;
                            break;
                        }
                        else
                        {
                            ret = wc_AesGcmDecrypt(&cipher.decrypt.aes, c->process_text + process_total,c->partial_cipher + 18,cipher_length,c->nonce,12, c->partial_cipher + 18 + cipher_length,16,0, 0);
                            if(ret == AES_GCM_AUTH_E) {
                                pr_err("%s %d :error during authentication",__FUNCTION__,__LINE__);
                                do_kill(c->client);
                            }
                            else
                            {
                                increment_nonce(c->nonce);
//#if defined(NDEBUG)
//#else
//                                dump("NONCE",c->nonce,12);
//#endif
                                process_total += cipher_length;
//                                c->half_done = 0;
//                                c->payload_length = 0;
                                ASSERT(c->partial_cipherl >= cipher_length + 34);
                                c->partial_cipherl -= (cipher_length + 34);
                                //pr_info("%s %u %u",__FUNCTION__,__LINE__,c->partial_cipherl);
//                                c->partial_cipher = realloc(c->partial_cipher + cipher_length + 34, c->partial_cipherl);
                                if (c->partial_cipherl !=0)
                                {
                                    memmove(c->partial_cipher,c->partial_cipher + cipher_length + 34, c->partial_cipherl);
//				    memset(c->partial_cipher + c->partial_cipherl,0, 2048 - c->partial_cipherl );
                                }
                            }
                        }
                    }
                }
                else
                {
//#if defined(NDEBUG)
//#else
//                    pr_info("%s %u %u",__FUNCTION__,__LINE__,c->partial_cipherl);
//#endif
                    if (c->partial_cipherl < c->payload_length + 34 )
                    {
//                        c->half_done = 1;
//                        c->payload_length = cipher_length;
                        //c->process_len = 0;
                        break;
                    }
                    else
                    {
//#if defined(NDEBUG)
//#else
//                        dump("NONCE",c->nonce,12);
//#endif
                        //pr_info("%s %u %lu",__FUNCTION__,__LINE__,c->payload_length);
                        //pr_info("%s %u %lu",__FUNCTION__,__LINE__,process_total);
                        int ret;
                        ret = wc_AesGcmDecrypt(&cipher.decrypt.aes,c->process_text + process_total,c->partial_cipher + 18, c->payload_length, c->nonce, 12, c->partial_cipher + 18 + c->payload_length,16,0,0 );
                        if(ret == AES_GCM_AUTH_E)
                        {
                            pr_err("%s %d :error during authentication",__FUNCTION__,__LINE__);
                            do_kill(c->client);
                        }
                        else
                        {
                            increment_nonce(c->nonce);
//#if defined(NDEBUG)
//#else
//                            dump("NONCE",c->nonce,12);
//#endif
                            process_total += c->payload_length;

                            ASSERT(c->partial_cipherl >= c->payload_length + 34);
                            c->partial_cipherl -= (c->payload_length + 34);
                            if (c->partial_cipherl !=0)
                            {
//                            c->partial_cipher = realloc(c->partial_cipher + c->payload_length + 34, c->partial_cipherl);
                                memmove(c->partial_cipher,c->partial_cipher + c->payload_length + 34, c->partial_cipherl);
                            }
                            c->payload_length = 0;
                            c->half_done = 0;
//			    c->process_len = process_total;
                        }
                    }
                }
            }
        }
        c->process_len = process_total;
//	pr_info("%s %u %lu",__FUNCTION__,__LINE__,c->process_len);

    }
    //  printf("---decrypt plain---\n");
    //  for (i = 0; i < 5; i++) printf("%02x ", (unsigned char)plain[i]);
    //  printf("\n");

    //free(encrypt);

//    return plain;
}

#if defined(NDEBUG)
#else

void
dump(unsigned char *tag, unsigned char *text, unsigned int len)
{
    unsigned int i;
    printf("%s: ", tag);
    for (i = 0; i < len; i++)
        printf("0x%02x ", text[i]);
    printf("\n");
}
#endif

void cleanup_cipher()
{
    if (cipher.key)
    {
        free(cipher.key);
        cipher.key = 0;
    }
    if (cipher.decrypt.iv)
    {
        free(cipher.decrypt.iv);
        cipher.decrypt.iv = 0;
    }
    if (cipher.encrypt.iv)
    {
        free(cipher.encrypt.iv);
        cipher.encrypt.iv = 0;
    }
    if (cipher.decrypt.sub_key)
    {
        free(cipher.decrypt.sub_key);
        cipher.decrypt.sub_key = 0;
    }
    if (cipher.encrypt.sub_key)
    {
        free(cipher.encrypt.sub_key);
        cipher.encrypt.sub_key = 0;
    }
    //    EVP_CIPHER_CTX_cleanup(&cipher.encrypt.ctx);
    //    EVP_CIPHER_CTX_cleanup(&cipher.decrypt.ctx);
}

void create_key(unsigned char * iv, int ivl,unsigned char * true_key)
{
    /* shadowsocks rc4-md5 derivation: true_key = MD5(key || iv). The
     * lengths come from the cipher config instead of hardcoded 16/32, and
     * the 64-byte buffer covers the largest key (32) plus the largest IV
     * (32), so no key/IV combination can overflow it. */
    unsigned char key_iv[64];
    /* Debug-only guards: future methods with longer keys or IVs must not
     * silently overflow key_iv, and the caller's true_key buffer is a
     * single 16-byte MD5 digest. */
    ASSERT(cipher.keyl + (size_t) ivl <= sizeof (key_iv));
    ASSERT(cipher.keyl <= MD5_DIGEST_LENGTH);
    memcpy(key_iv, cipher.key, cipher.keyl);
    memcpy(key_iv + cipher.keyl, iv, ivl);
    md5(key_iv, cipher.keyl + ivl, true_key);
}

/*
 * message must be uint8_t[16]
 */
void md5(const uint8_t *text, size_t len, uint8_t *digest)
{
    Md5 md5;
    wc_InitMd5(&md5);
    wc_Md5Update(&md5, text, len);  // can be called again and again
    wc_Md5Final(&md5, digest);
}

int bytes_to_key(const uint8_t *pass, int datal, uint8_t *key, uint8_t *iv)
{
    unsigned char md_buf[MD5_DIGEST_LENGTH];
    int niv;
    int nkey;
    int addmd;
    unsigned int mds;
    unsigned int i;
    int rv;
//    md5_state_t hash_state;
    Md5 md5;
    //    nkey = cipher_key_size(cipher);
    nkey = cipher.keyl;
    //    niv = cipher_iv_size(cipher);
    niv = cipher.ivl;
    rv = nkey;
    if (pass == NULL)
    {
        return nkey;
    }

    addmd = 0;
    //    mds = md_get_size(md);
    mds = 16;
    for (;;)
    {
        int error;
        do
        {
            error = 1;
//            md5_init(&hash_state);
            wc_InitMd5(&md5);
            if (addmd)
            {
//                md5_append(&hash_state, &(md_buf[0]), mds);
                wc_Md5Update(&md5, &(md_buf[0]), mds);
            }
            else
            {
                addmd = 1;
            }
//            md5_append(&hash_state, pass, datal);
            wc_Md5Update(&md5,pass,datal);
//            md5_finish(&hash_state, &(md_buf[0]));
            wc_Md5Final(&md5,&(md_buf[0]));
            error = 0;
        }
        while (0);
        if (error)
        {
            memset(md_buf, 0, MD5_DIGEST_LENGTH);
            return 0;
        }

        i = 0;
        if (nkey)
        {
            for (;;)
            {
                if (nkey == 0) break;
                if (i == mds) break;
                if (key != NULL)
                    *(key++) = md_buf[i];
                nkey--;
                i++;
            }
        }
        if (niv && (i != mds))
        {
            for (;;)
            {
                if (niv == 0) break;
                if (i == mds) break;
                if (iv != NULL)
                    *(iv++) = md_buf[i];
                niv--;
                i++;
            }
        }
        if ((nkey == 0) && (niv == 0)) break;
    }
    memset(md_buf, 0, MD5_DIGEST_LENGTH);
    return rv;
}

/* This assumes a 12-byte nonce! */
void increment_nonce(unsigned char *nonce) {
    if (!++nonce[0]) if (!++nonce[1]) if (!++nonce[2]) if (!++nonce[3])
                    if (!++nonce[4]) if (!++nonce[5]) if (!++nonce[6]) if (!++nonce[7])
                                    if (!++nonce[8]) if (!++nonce[9]) if (!++nonce[10]) if (!++nonce[11])
                                                {
                                                    /* If you get here, you're out of nonces.  This really shouldn't happen
                                                     * with an 12-byte nonce;
                                                     */
                                                    return;
                                                }
//#if defined(NDEBUG)
//#else
//    dump("NONCE",nonce,12);
//#endif
}
