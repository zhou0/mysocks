/*
 * File:   cipher.h
 * Author: lizhou
 *
 * Created on 2017年3月31日, 下午 9:55
 */

#ifndef CIPHER_H
#define	CIPHER_H
#include "arcfour.h"
#define MD5_DIGEST_LENGTH 16
#ifdef	__cplusplus
extern "C"
{
#endif

typedef struct
{
    size_t keyl;
    size_t ivl;
    uint8_t * key;
    //        const EVP_CIPHER * type;

    struct
    {
        //            int init;
        //            EVP_CIPHER_CTX ctx;
        arcfour_context ctx;
//        uv_buf_t iv;
        uint8_t * iv;
    } encrypt, decrypt;
} cipher_t;

#if defined(NDEBUG)
#else
void dump(unsigned char *tag, unsigned char *text, unsigned int len);
#endif
//cipher_t * cipher_new    (const char *);
void initialize_cipher();
//void destroy_cipher(cipher_t *);
//void    cipher_encrypt(shadow_t   *, size_t,  uv_buf_t *, uv_buf_t *);
//void      cipher_decrypt(shadow_t   *, size_t,  uv_buf_t *, uv_buf_t *);
#if defined(_WIN32)
/* Microsoft Windows (32-bit). ------------------------------ */
void cipher_encrypt(conn*, ULONG * encryptl,
                    const char * plain, size_t plainl);
void cipher_decrypt(conn *, ULONG * plainl,
                    const unsigned char * encrypt, size_t encryptl);
#else
void cipher_encrypt(conn*, size_t * encryptl,
                    const char * plain, size_t plainl);
void cipher_decrypt(conn *, size_t * plainl,
                    const unsigned char * encrypt, size_t encryptl);
#endif
void cleanup_cipher();
void create_key(unsigned char * iv, int,char *);
void md5(const uint8_t *text, size_t, char *message);
/* Entropy helper for the plain (rc4) cipher backend on Windows. Declared for
 * _WIN32, matching both the MSVC and MinGW builds of src/cipher.c. */
#if defined(_WIN32)
int msc_getentropy(void *buf);
#endif
int bytes_to_key(const uint8_t *pass, int datal, uint8_t *key, uint8_t *iv);

#ifdef	__cplusplus
}
#endif

#endif	/* CIPHER_H */

