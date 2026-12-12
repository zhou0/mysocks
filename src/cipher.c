/*
 * File:   cipher.c
 * Author: lizhou
 *
 * Created on 2017年3月31日, 下午 9:55
 */

/* _GNU_SOURCE unlocks extra libc declarations on glibc. The build system may
 * already define it on the command line (the MinGW branch of CMakeLists.txt
 * does), so guard against a benign-but-noisy redefinition warning. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stddef.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#if defined(__linux__)
/* Linux. --------------------------------------------------- */
#include <linux/random.h>
#include <features.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif
#if defined(_WIN32)
/* MSVC and MinGW-w64 alike: rand_s() is only declared when _CRT_RAND_S is
 * defined BEFORE <stdlib.h> is included. malloc.h supplies _alloca used
 * elsewhere in the Windows paths. */
#include <malloc.h>
#define _CRT_RAND_S
#include <stdlib.h>
/* MSYS2's mingw64 gcc (msvcrt runtime) still does not declare rand_s() in
 * <stdlib.h> even with _CRT_RAND_S defined - the header only declares it
 * for some CRT configurations - while the linked msvcrt.dll has exported
 * the symbol since Windows XP SP2. GCC 14 rejects implicit function
 * declarations, so declare a compatible prototype here. errno_t is a
 * typedef of int on all Windows CRTs, so this declaration is compatible
 * with the CRT's own one, and a repeated compatible declaration is legal
 * C: no conflict whether or not the header declared it. */
#if defined(__MINGW32__)
int rand_s(unsigned int *);
#endif
#else
#include <stdlib.h>
#endif
#include "md5.h"
#include "arcfour.h"
#include "defs.h"
#include "cipher.h"

extern server_config config;
cipher_t cipher;

void initialize_cipher()
{
    //    cipher_t * cipher = calloc(1, sizeof (cipher_t));
    //cipher.encrypt.init = 0;
    //cipher.decrypt.init = 0;
    pr_info("%s %s", __FUNCTION__, config.method);
    if (strcmp(config.method, "rc4-md5") == 0)
    {
        config.method = "rc4";
    }
    //    cipher.type = EVP_get_cipherbyname(config.method);
    if (strcmp(config.method, "rc4") == 0)
    {
        cipher.keyl = 16;
        cipher.ivl = 16;
        cipher.key = malloc(cipher.keyl);

        bytes_to_key((uint8_t *) config.password, (int) strlen(config.password),
                     cipher.key, 0);
        /*
        #if defined(NDEBUG)
        #else
                dump("KEY", cipher.key, cipher.keyl);
        #endif
         */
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

/* On any Windows (32- or 64-bit) the length parameters are ULONG, matching
 * the declarations in cipher.h. NOTE: the old code had a "#if defined(_WIN64)"
 * branch that contained only a comment and no function signature - it made
 * the following "{" a syntax error on 64-bit builds (MinGW64 defines _WIN64,
 * unlike 32-bit-only MSVC setups). The signature now simply follows
 * cipher.h: ULONG* for _WIN32 (which covers _WIN64), size_t* elsewhere. */
#if defined(_WIN32)
/* Microsoft Windows (32- or 64-bit). ------------------------ */
void cipher_encrypt(conn* c, ULONG * encryptl,
                    const char * plain, size_t plainl)
#else
void cipher_encrypt(conn* c, size_t * encryptl,
                    const char * plain, size_t plainl)
#endif
{
    uint8_t * dst;
    ASSERT( plain == c->t.buf);
    //    pr_info("%s %lu", __FUNCTION__, plainl);
    //    cipher_t * cipher = shadow->cipher;
//    unsigned char * encrypt = 0;

    // if (!cipher.encrypt.init) {
    if (c->request_length)
    {
        //            int ivl;
        size_t prepend;
        unsigned char *true_key = malloc(16);
//        uint8_t * src, * ptr;

        //shadow->cipher->encrypt.iv = malloc(ivl);

#if defined(_WIN32) || defined(_WIN64)
        /* Microsoft Windows. --------------------------------------- */
        msc_getentropy(cipher.encrypt.iv);

#elif (defined(__unix__) || defined(unix) || (defined(__APPLE__) && defined(__MACH__)))
        /* UNIX-style OS. ------------------------------------------- */
#if defined (__GLIBC__) && (__GLIBC_MINOR__ >= 25)
        syscall(SYS_getrandom, cipher.encrypt.iv, cipher.ivl, 0);
#else
        double d1 = drand48();
        double d2 = drand48();
        memcpy(cipher.encrypt.iv, &d1, sizeof (d1));
        memcpy(cipher.encrypt.iv + sizeof (d1), &d2, sizeof (d2));
#endif
#endif
        create_key(cipher.encrypt.iv, cipher.ivl,true_key);
        arcfour_setkey(&cipher.encrypt.ctx, true_key, cipher.keyl);
        free(true_key);
        /*
        #if defined(NDEBUG)
        #else
        dump("IV", cipher.encrypt.iv, cipher.ivl);
        #endif
         */
        //            cipher.encrypt.iv = malloc(ivl);
        //            memcpy(cipher.encrypt.iv,iv,ivl);
        //            cipher.ivl = ivl;
        //        cipher.encrypt.init = 1;
        //    c->init = 1;
        //}

        //ASSERT(c->request != 0);
        //if( c->request_length )
        // {
        //        size_t prepend = shadow->socks5->len - 3
        //                pr_info("%s %lu", __FUNCTION__, c->request_length);

        prepend = c->request_length - 3;
        /* do_req_parse() caps request_length at sizeof(request) (262), so
         * prepend + plainl never overflows the t.buf read buffer. */
        ASSERT(prepend + plainl <= sizeof (c->t.buf));

//        src = malloc(prepend + plainl);
//#if defined (_MSC_VER)
//             src = _malloca(prepend + plainl);
//#else
//             src = malloc(prepend + plainl);
//#endif
        //        src = malloc(plainl);
//             ptr = src + prepend;
//	     ptr = c->process_text + prepend;
        //memcpy(src, &shadow->socks5->data->atyp, prepend);
        /*
        #if defined(NDEBUG)
        #else
                dump("REQUEST", c->request, c->request_length);
                dump("REQUEST2", c->request + 3, prepend);
        #endif
         */
//             memcpy(src, c->request + 3, prepend);
        memcpy(c->process_text, cipher.encrypt.iv, cipher.ivl);
        memcpy(c->t.buf + prepend, plain, plainl);
        memcpy(c->t.buf, c->request + 3, prepend);
        plainl += prepend;
//        arcfour_stream(&cipher.encrypt.ctx, c->t.buf, c->process_text + cipher.ivl, plainl);
        *encryptl = (size_t)(cipher.ivl + plainl);
//        encrypt = malloc(*encryptl);
//        memcpy(encrypt, cipher.encrypt.iv, cipher.ivl);
//             memcpy(c->process_text, cipher.encrypt.iv, cipher.ivl);
//        dst = (uint8_t *) encrypt + cipher.ivl;
        dst = (uint8_t *) c->process_text + cipher.ivl;
        //    printf("---iv---\n");
        //    for (i = 0; i < ivl; i++) printf("%02x ", iv[i]);
        //    printf("\n");
        //
        //    printf("---key---\n");
        //    for (i = 0; i < cipher->keyl; i++) printf("%02x ", cipher->key[i]);
        //    printf("\n");

        //        free(iv);
//             plain = (char *) src;
//        plainptr = src;
        //cipher.encrypt.init = 1
        //        c->init = 1;
//        c->request = 0;
//             if (c->request)
//    {
//        free(c->request);
//        }
        c->request_length = 0;
    }
    else
    {
        //        pr_info("%s",__FUNCTION__);

        *encryptl = plainl;
//		plainptr = plain;
//        encrypt = malloc(*encryptl);
//        dst = (uint8_t *) encrypt;
        dst = (uint8_t *) c->process_text;
    }
    c->process_len = *encryptl;
    //    EVP_CipherUpdate(&cipher.encrypt.ctx, dst, &l, (uint8_t *) plain, (int) plainl);
    arcfour_stream(&cipher.encrypt.ctx, c->t.buf, dst, plainl);
    //  printf("---encrypt count---\n");
    //  printf("%d %lu %lu\n", _, *encryptl, plainl);

    //  printf("---encrypt plain---\n");
    //  for (i = 0; i < 20; i++) printf("%02x ", src[i]);
    //  printf("\n");

    //  printf("---encrypt---\n");
    //  for (i = 0; i < len; i++) printf("%02x ", dst[i]);
    //  printf("\n");
//#ifdef _MSC_VER
//    _freea(plain);
//#else
//    free(plain);
//#endif
//        free(plain);

//    return encrypt;
}

/* Same signature rule as cipher_encrypt above: ULONG* lengths on any
 * Windows (the empty _WIN64 branch that broke 64-bit builds is gone). */
#if defined(_WIN32)
/* Microsoft Windows (32- or 64-bit). ------------------------ */
void cipher_decrypt(conn *c, ULONG * plainl, const unsigned char * encrypt, size_t encryptl)
#else
void cipher_decrypt(conn *c, size_t * plainl, const unsigned char * encrypt, size_t encryptl)
#endif
{
    //    pr_info("%s %lu", __FUNCTION__, encryptl);
    //    cipher_t * cipher = shadow->cipher;
//    unsigned char * plain = 0;

    uint8_t * src;

    //if (!cipher.decrypt.init) {
    //if (!c->init) {
    if (c->request_length < cipher.ivl)
    {
//        c->request = malloc(cipher.ivl);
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
//        cipher.decrypt.iv = malloc(cipher.ivl);
            memcpy(cipher.decrypt.iv + c->request_length, encrypt, cipher.ivl - c->request_length);
            /* First full IV received: derive the session decrypt key the
             * same way the encrypt side does (MD5(key || IV)). The method
             * check must include plain "rc4" because initialize_cipher()
             * rewrites "rc4-md5" to "rc4" at startup -- with only the old
             * "rc4-md5" comparison this block was dead code and the decrypt
             * context was used uninitialized. */
            if (strcmp(config.method, "rc4") == 0 || strcmp(config.method, "rc4-md5") == 0)
            {
                unsigned char *true_key = malloc(MD5_DIGEST_LENGTH);
                create_key(cipher.decrypt.iv, cipher.ivl,true_key);
                arcfour_setkey(&cipher.decrypt.ctx, true_key, cipher.keyl);
                free(true_key);
            }

            //    if (c->request == 0) {

            *plainl = encryptl - cipher.ivl + c->request_length;
//          plain = malloc(*plainl);
            src = (uint8_t *) encrypt + cipher.ivl - c->request_length;
//          printf("---iv---\n");
//          for (i = 0; i < ivl; i++) printf("%02x ", iv[i]);
//          printf("\n");
//
//          printf("---key---\n");
            //    for (i = 0; i < cipher->keyl; i++) printf("%02x ", cipher->key[i]);
            //    printf("\n");
//            c->request = malloc(cipher.ivl);
            memcpy(c->request, cipher.decrypt.iv, cipher.ivl);
            c->request_length = cipher.ivl;
            //        free(iv);
            //    cipher.decrypt.init = 1;
            //        c->init = 1;
        }
    }
    else
    {

        *plainl = encryptl;
        src = (uint8_t *) encrypt;
//        plain = malloc(*plainl);

    }

    c->process_len = *plainl;
    arcfour_stream(&cipher.decrypt.ctx, src, c->process_text, *plainl);

    //  printf("---decrypt plain---\n");
    //  for (i = 0; i < 5; i++) printf("%02x ", (unsigned char)plain[i]);
    //  printf("\n");

    //free(encrypt);

//    return plain;
}

#if defined(NDEBUG)
#else

void dump(unsigned char *tag, unsigned char *text, unsigned int len)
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
    //    EVP_CIPHER_CTX_cleanup(&cipher.encrypt.ctx);
    //    EVP_CIPHER_CTX_cleanup(&cipher.decrypt.ctx);
}

void create_key(unsigned char * iv, int ivl,char * true_key)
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
void md5(const uint8_t *text, size_t len, char *digest)
{
    md5_state_t state;
    md5_init(&state);
    md5_append(&state, text, len);
    md5_finish(&state, digest);
}

/* Windows entropy source. Guarded on _WIN32 (not just _MSC_VER) because the
 * call site below is compiled whenever _WIN32 is defined, and the plain
 * "ssclient" binary is built with MinGW gcc on Windows CI as well, where it
 * would otherwise fail to link (msc_getentropy undefined). rand_s() is
 * available in both MSVC and MinGW-w64 runtimes (msvcrt.dll, XP SP2+). */
#if defined(_WIN32)
int msc_getentropy(void *buf)
{
    unsigned int i;
    unsigned int j;
//    srand((unsigned) time(NULL));
    /* rand_s() returns errno_t (an int); plain int avoids relying on the
     * errno_t typedef being present in the MinGW headers. */
    int             err;
    for (i = 0; i < 4; i++)
    {
        err = rand_s( &j );
        memcpy((char *) buf + i * sizeof (j), &j, sizeof (j));
    }
    return 0;
}
#endif

int bytes_to_key(const uint8_t *pass, int datal, uint8_t *key, uint8_t *iv)
{
    unsigned char md_buf[MD5_DIGEST_LENGTH];
    int niv;
    int nkey;
    int addmd;
    unsigned int mds;
    unsigned int i;
    int rv;
    md5_state_t hash_state;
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
            md5_init(&hash_state);
            if (addmd)
            {
                md5_append(&hash_state, &(md_buf[0]), mds);
            }
            else
            {
                addmd = 1;
            }
            md5_append(&hash_state, pass, datal);

            md5_finish(&hash_state, &(md_buf[0]));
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
