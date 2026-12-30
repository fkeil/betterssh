/* TLS for the servers of vaults, over OpenSSL's libssl, which is built and shipped together with the libcrypto that bssh uses anyway. It never
   touches a socket: bytes go in and come out, and waiting is somebody else's business.

   The certificate always has to be right, there is no switch for that. Who counts as trusted: the certificates that the caller brings, and only
   those, or else what this computer trusts, on Windows as Windows itself sees it. */
#ifdef _WIN32
#define CERT_CHAIN_PARA_HAS_EXTRA_FIELDS
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>
/* Windows has macros of these names. */
#undef FAILED
#undef X509_NAME
#undef X509_EXTENSIONS
#undef PKCS7_SIGNER_INFO
#undef OCSP_REQUEST
#undef OCSP_RESPONSE
#endif
#include "os.h"
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

struct bssh_tls {
    SSL_CTX *ctx;
    SSL *ssl;
    /* What came from the server, and what goes to it. They belong to ssl. */
    BIO *in, *out;
    /* The connection has ended. */
    int cut;
    char host[256];
    int is_address;
    char why[300];
};

static void note(struct bssh_tls *t, const char *text) { if (!t->why[0]) snprintf(t->why, sizeof t->why, "%s", text); }

/* The name in the certificate is checked here on every system. No partial wildcards such as w*.example.com, and no old certificates that have
   the name only in their subject. */
#define NAME_RULES (X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT)

static int add_all(X509_STORE *store, const uint8_t *pem, size_t n) {
    if (n > INT_MAX) return 0;
    BIO *b = BIO_new_mem_buf(pem, (int)n);
    int many = 0;
    for (X509 *c; b && (c = PEM_read_bio_X509(b, NULL, NULL, NULL)); X509_free(c)) many += X509_STORE_add_cert(store, c) == 1;
    BIO_free(b);
    ERR_clear_error();
    return many;
}

#ifdef _WIN32
static PCCERT_CONTEXT to_windows(X509 *c) {
    uint8_t *der = NULL;
    int n = i2d_X509(c, &der);
    PCCERT_CONTEXT w = n > 0 ? CertCreateCertificateContext(X509_ASN_ENCODING, der, (DWORD)n) : NULL;
    OPENSSL_free(der);
    return w;
}
/* Windows decides who is trusted: it knows the user's and the company's certificates, and fetches a root that it knows but does not have yet. */
static int ask_windows(X509_STORE_CTX *c, void *arg) {
    struct bssh_tls *t = arg;
    X509 *leaf = X509_STORE_CTX_get0_cert(c);
    STACK_OF(X509) *sent = X509_STORE_CTX_get0_untrusted(c);
    int e = X509_V_ERR_UNSPECIFIED;
    PCCERT_CHAIN_CONTEXT chain = NULL;
    PCCERT_CONTEXT first = leaf ? to_windows(leaf) : NULL;
    HCERTSTORE others = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    for (int i = 0; others && i < sk_X509_num(sent); i++) {
        PCCERT_CONTEXT w = to_windows(sk_X509_value(sent, i));
        if (w) { CertAddCertificateContextToStore(others, w, CERT_STORE_ADD_ALWAYS, NULL); CertFreeCertificateContext(w); }
    }
    char *usage[] = {(char *)szOID_PKIX_KP_SERVER_AUTH};
    CERT_CHAIN_PARA want = {.cbSize = sizeof want, .RequestedUsage = {.dwType = USAGE_MATCH_TYPE_AND, .Usage = {1, usage}}, .dwUrlRetrievalTimeout = 5000};
    if (first && others && CertGetCertificateChain(NULL, first, NULL, others, &want, 0, NULL, &chain)) {
        /* The name is not Windows' business here, see NAME_RULES. */
        SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl = {.cbSize = sizeof ssl, .dwAuthType = AUTHTYPE_SERVER, .fdwChecks = 0x1000 /* SECURITY_FLAG_IGNORE_CERT_CN_INVALID */};
        CERT_CHAIN_POLICY_PARA rules = {.cbSize = sizeof rules, .pvExtraPolicyPara = &ssl};
        CERT_CHAIN_POLICY_STATUS said = {.cbSize = sizeof said};
        if (CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &rules, &said)) {
            switch (said.dwError) {
            case 0: e = X509_V_OK; break;
            case (DWORD)CERT_E_EXPIRED: e = X509_V_ERR_CERT_HAS_EXPIRED; break;
            case (DWORD)CERT_E_UNTRUSTEDROOT: case (DWORD)CERT_E_CHAINING: e = X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY; break;
            case (DWORD)CRYPT_E_REVOKED: e = X509_V_ERR_CERT_REVOKED; break;
            case (DWORD)CERT_E_WRONG_USAGE: e = X509_V_ERR_INVALID_PURPOSE; break;
            default: e = X509_V_ERR_CERT_UNTRUSTED;
            }
        }
    }
    if (chain) CertFreeCertificateChain(chain);
    if (first) CertFreeCertificateContext(first);
    if (others) CertCloseStore(others, 0);
    if (e == X509_V_OK && (t->is_address ? X509_check_ip_asc(leaf, t->host, 0) : X509_check_host(leaf, t->host, 0, NAME_RULES, NULL)) != 1)
        e = t->is_address ? X509_V_ERR_IP_ADDRESS_MISMATCH : X509_V_ERR_HOSTNAME_MISMATCH;
    X509_STORE_CTX_set_error(c, e);
    return e == X509_V_OK;
}
#else
/* Where OpenSSL was told at its making to look, which every distribution sets to its own list. SSL_CERT_FILE and SSL_CERT_DIR do not count: a
   variable that somebody left there must not decide who may see a password. */
static void trust_system(X509_STORE *store) {
    static const char *const others[] = {"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"};
    int many = X509_STORE_load_file(store, X509_get_default_cert_file()) == 1;
    many += X509_STORE_load_path(store, X509_get_default_cert_dir()) == 1;
    /* The directory can be there and empty. */
    for (size_t i = 0; i < sizeof others / sizeof *others; i++) if (X509_STORE_load_file(store, others[i]) == 1) break;
    (void)many;
    ERR_clear_error();
}
#endif

void bssh_os_tls_free(struct bssh_tls *t) {
    if (!t) return;
    SSL_free(t->ssl);
    SSL_CTX_free(t->ctx);
    OPENSSL_cleanse(t, sizeof *t);
    OPENSSL_free(t);
    ERR_clear_error();
}
/* host: a name in ASCII, or an address. pem: the only certificates to trust, or nothing for those of this computer. NULL: there is no usable
   certificate in pem, or memory is short. */
struct bssh_tls *bssh_os_tls_new(const uint8_t *host, size_t hn, const uint8_t *pem, size_t pn) {
    /* No openssl.cnf: OPENSSL_CONF could name one that loads other code or allows old versions. */
    if (OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL) != 1) return NULL;
    struct bssh_tls *t = OPENSSL_zalloc(sizeof *t);
    if (!t) return NULL;
    if (hn == 0 || hn >= sizeof t->host || memchr(host, 0, hn)) goto bad;
    memcpy(t->host, host, hn);
    ASN1_OCTET_STRING *ip = a2i_IPADDRESS(t->host);
    t->is_address = ip != NULL;
    ASN1_OCTET_STRING_free(ip);
    t->ctx = SSL_CTX_new(TLS_client_method());
    if (!t->ctx || SSL_CTX_set_min_proto_version(t->ctx, TLS1_2_VERSION) != 1) goto bad;
    SSL_CTX_set_security_level(t->ctx, 2);
    /* For TLS 1.2: a key of its own for every connection, and no mode with separate MAC. TLS 1.3 has nothing else. */
    if (SSL_CTX_set_cipher_list(t->ctx, "ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL") != 1) goto bad;
    SSL_CTX_set_options(t->ctx, SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_TICKET | SSL_OP_CLEANSE_PLAINTEXT);
    SSL_CTX_set_session_cache_mode(t->ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_verify(t->ctx, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_verify_depth(t->ctx, 8);
    X509_STORE *store = SSL_CTX_get_cert_store(t->ctx);
    if (pn > 0) {
        /* It may as well be the certificate of the server itself, or of an authority in the middle. */
        if (add_all(store, pem, pn) == 0) goto bad;
        X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN);
    } else {
#ifdef _WIN32
        SSL_CTX_set_cert_verify_callback(t->ctx, ask_windows, t);
#else
        trust_system(store);
#endif
    }
    t->ssl = SSL_new(t->ctx);
    if (!t->ssl) goto bad;
    X509_VERIFY_PARAM *rules = SSL_get0_param(t->ssl);
    X509_VERIFY_PARAM_set_hostflags(rules, NAME_RULES);
    if (t->is_address ? X509_VERIFY_PARAM_set1_ip_asc(rules, t->host) != 1 : X509_VERIFY_PARAM_set1_host(rules, t->host, 0) != 1 || SSL_set_tlsext_host_name(t->ssl, t->host) != 1) goto bad;
    static const unsigned char http[] = "\x08http/1.1";
    if (SSL_set_alpn_protos(t->ssl, http, sizeof http - 1) != 0) goto bad;
    t->in = BIO_new(BIO_s_mem());
    t->out = BIO_new(BIO_s_mem());
    if (!t->in || !t->out) { BIO_free(t->in); BIO_free(t->out); goto bad; }
    /* An empty buffer is no end: see cut. */
    BIO_set_mem_eof_return(t->in, -1);
    BIO_set_mem_eof_return(t->out, -1);
    SSL_set_bio(t->ssl, t->in, t->out);
    SSL_set_connect_state(t->ssl);
    ERR_clear_error();
    return t;
bad:
    bssh_os_tls_free(t);
    return NULL;
}
/* What came from the server. Nothing: it has ended the connection. */
int32_t bssh_os_tls_feed(struct bssh_tls *t, const uint8_t *b, size_t n) {
    if (n == 0) { t->cut = 1; return 0; }
    size_t w = 0;
    int ok = BIO_write_ex(t->in, b, n, &w) == 1 && w == n;
    ERR_clear_error();
    return ok ? 0 : FAILED;
}
/* What goes to the server: how many bytes, or 0. */
int64_t bssh_os_tls_output(struct bssh_tls *t, uint8_t *out, size_t on) {
    size_t n = 0;
    if (on == 0 || BIO_read_ex(t->out, out, on, &n) != 1) n = 0;
    ERR_clear_error();
    return (int64_t)n;
}
/* Whether something went wrong for good, and what it was. */
static int64_t outcome(struct bssh_tls *t, int r) {
    int e = SSL_get_error(t->ssl, r);
    unsigned long first = ERR_peek_error();
    long cert = SSL_get_verify_result(t->ssl);
    if (e == SSL_ERROR_WANT_READ && !t->cut) return AGAIN;
    if (e == SSL_ERROR_ZERO_RETURN) return 0;
    if (cert != X509_V_OK) {
        /* INSECURE: the certificate. */
        note(t, X509_verify_cert_error_string(cert));
        ERR_clear_error();
        return INSECURE;
    }
    if (t->cut) note(t, "the server ended the connection in the middle");
    const char *said = first ? ERR_reason_error_string(first) : NULL;
    note(t, said ? said : "TLS failed");
    ERR_clear_error();
    return t->cut ? GONE : FAILED;
}
/* The handshake: 1 when it is done, AGAIN until then, INSECURE for the wrong certificate, GONE if the connection ended, or FAILED. */
int64_t bssh_os_tls_step(struct bssh_tls *t) {
    ERR_clear_error();
    int r = SSL_do_handshake(t->ssl);
    if (r == 1) return SSL_get_verify_result(t->ssl) == X509_V_OK ? 1 : INSECURE;
    int64_t o = outcome(t, r);
    return o == 0 ? GONE : o;
}
/* All of b, after the handshake: 0, or FAILED. */
int32_t bssh_os_tls_write(struct bssh_tls *t, const uint8_t *b, size_t n) {
    size_t w = 0;
    ERR_clear_error();
    int ok = n == 0 || (SSL_is_init_finished(t->ssl) && SSL_write_ex(t->ssl, b, n, &w) == 1 && w == n);
    ERR_clear_error();
    return ok ? 0 : FAILED;
}
/* Bytes from the server, 0 when it has said that there are no more, AGAIN, GONE if the connection ended without that, or FAILED. */
int64_t bssh_os_tls_read(struct bssh_tls *t, uint8_t *out, size_t on) {
    size_t n = 0;
    ERR_clear_error();
    if (on > 0 && SSL_read_ex(t->ssl, out, on, &n) == 1) return (int64_t)n;
    return outcome(t, 0);
}
/* Says goodbye. The bytes for that are in the output. */
void bssh_os_tls_end(struct bssh_tls *t) { if (SSL_is_init_finished(t->ssl)) (void)SSL_shutdown(t->ssl); ERR_clear_error(); }
/* Why it did not work, for people. */
int64_t bssh_os_tls_why(struct bssh_tls *t, uint8_t *out, size_t on) {
    size_t n = strlen(t->why);
    if (n > on) n = on;
    memcpy(out, t->why, n);
    return (int64_t)n;
}
