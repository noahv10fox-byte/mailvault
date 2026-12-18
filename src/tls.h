#ifndef MV_TLS_H
#define MV_TLS_H

/* Minimal OpenSSL binding. Uses the system headers when they exist and falls
 * back to the stable OpenSSL 3 ABI prototypes otherwise, so the build works
 * on machines that only ship libssl.so.3 / libcrypto.so.3. */
#if defined(__has_include)
#if __has_include(<openssl/ssl.h>)
#include <openssl/ssl.h>
#define MV_HAVE_OPENSSL_HEADERS 1
#endif
#endif

#ifndef MV_HAVE_OPENSSL_HEADERS
typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_st SSL;
typedef struct ssl_method_st SSL_METHOD;
extern const SSL_METHOD *TLS_server_method(void);
extern SSL_CTX *SSL_CTX_new(const SSL_METHOD *method);
extern void SSL_CTX_free(SSL_CTX *ctx);
extern int SSL_CTX_use_certificate_file(SSL_CTX *ctx, const char *file, int type);
extern int SSL_CTX_use_PrivateKey_file(SSL_CTX *ctx, const char *file, int type);
extern int SSL_CTX_check_private_key(const SSL_CTX *ctx);
extern SSL *SSL_new(SSL_CTX *ctx);
extern void SSL_free(SSL *ssl);
extern int SSL_set_fd(SSL *ssl, int fd);
extern int SSL_accept(SSL *ssl);
extern int SSL_read(SSL *ssl, void *buf, int num);
extern int SSL_write(SSL *ssl, const void *buf, int num);
extern int SSL_shutdown(SSL *ssl);
extern int SSL_get_error(const SSL *ssl, int ret);
#define SSL_FILETYPE_PEM 1
#define SSL_ERROR_ZERO_RETURN 6
#define SSL_ERROR_SYSCALL 5
#endif

#endif
