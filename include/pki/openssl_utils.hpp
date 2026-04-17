#pragma once

#include <memory>
#include <stdexcept>
#include <string>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

/**
 * @file openssl_utils.hpp
 * @brief OpenSSL 3.x RAII 래퍼 타입 및 공통 헬퍼
 *
 * unique_ptr + 커스텀 Deleter 패턴으로 모든 OpenSSL 핸들의
 * 누수(leak) 없는 자동 해제를 보장.
 */

namespace payment::pki {

// ─── RAII Deleter 구조체 ──────────────────────────────────────────────────────
struct X509Deleter      { void operator()(X509*       p) const noexcept { X509_free(p);       } };
struct EVPKeyDeleter    { void operator()(EVP_PKEY*   p) const noexcept { EVP_PKEY_free(p);   } };
struct EVPKeyCtxDeleter { void operator()(EVP_PKEY_CTX*p)const noexcept { EVP_PKEY_CTX_free(p);} };
struct X509CRLDeleter   { void operator()(X509_CRL*   p) const noexcept { X509_CRL_free(p);   } };
struct SSLCTXDeleter    { void operator()(SSL_CTX*     p) const noexcept { SSL_CTX_free(p);    } };
struct SSLDeleter       { void operator()(SSL*         p) const noexcept { SSL_free(p);        } };
struct BIODeleter       { void operator()(BIO*         p) const noexcept { BIO_free_all(p);    } };
struct ASN1TimeDeleter  { void operator()(ASN1_TIME*   p) const noexcept { ASN1_TIME_free(p);  } };
struct X509RevokedDeleter { void operator()(X509_REVOKED* p) const noexcept { X509_REVOKED_free(p); } };
struct ASN1IntDeleter   { void operator()(ASN1_INTEGER*p) const noexcept { ASN1_INTEGER_free(p); } };

// ─── RAII unique_ptr 타입 별칭 ────────────────────────────────────────────────
using UniqueX509      = std::unique_ptr<X509,        X509Deleter>;
using UniqueEVPKey    = std::unique_ptr<EVP_PKEY,    EVPKeyDeleter>;
using UniqueEVPKeyCtx = std::unique_ptr<EVP_PKEY_CTX,EVPKeyCtxDeleter>;
using UniqueCRL       = std::unique_ptr<X509_CRL,    X509CRLDeleter>;
using UniqueSSLCTX    = std::unique_ptr<SSL_CTX,     SSLCTXDeleter>;
using UniqueSSL       = std::unique_ptr<SSL,         SSLDeleter>;
using UniqueBIO       = std::unique_ptr<BIO,         BIODeleter>;
using UniqueASN1Time  = std::unique_ptr<ASN1_TIME,   ASN1TimeDeleter>;

// ─── 예외 타입 ────────────────────────────────────────────────────────────────
class PkiError : public std::runtime_error {
public:
    explicit PkiError(const std::string& msg)
        : std::runtime_error("[PKI] " + msg + "\n  OpenSSL: " + drain_errors()) {}

    /// OpenSSL 에러 큐를 비우고 문자열로 반환
    static std::string drain_errors() {
        std::string result;
        unsigned long err;
        while ((err = ERR_get_error()) != 0) {
            char buf[256];
            ERR_error_string_n(err, buf, sizeof(buf));
            if (!result.empty()) result += " | ";
            result += buf;
        }
        return result.empty() ? "(no detail)" : result;
    }
};

class TlsError : public std::runtime_error {
public:
    explicit TlsError(const std::string& msg)
        : std::runtime_error("[TLS] " + msg) {}
};

// ─── 인라인 헬퍼 ─────────────────────────────────────────────────────────────

/// BIO_s_mem에서 std::string으로 읽기
inline std::string bio_to_string(BIO* bio) {
    BUF_MEM* bptr = nullptr;
    BIO_get_mem_ptr(bio, &bptr);
    if (!bptr) return {};
    return {bptr->data, bptr->length};
}

/// PEM 스트링에서 X509 인증서 파싱
inline UniqueX509 pem_to_x509(const std::string& pem) {
    UniqueBIO bio{BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()))};
    X509* cert = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr);
    if (!cert) throw PkiError("Failed to parse X509 PEM");
    return UniqueX509{cert};
}

/// PEM 스트링에서 개인키 파싱
inline UniqueEVPKey pem_to_key(const std::string& pem) {
    UniqueBIO bio{BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()))};
    EVP_PKEY* key = PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr);
    if (!key) throw PkiError("Failed to parse private key PEM");
    return UniqueEVPKey{key};
}

/// PEM 스트링에서 CRL 파싱
inline UniqueCRL pem_to_crl(const std::string& pem) {
    UniqueBIO bio{BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()))};
    X509_CRL* crl = PEM_read_bio_X509_CRL(bio.get(), nullptr, nullptr, nullptr);
    if (!crl) throw PkiError("Failed to parse CRL PEM");
    return UniqueCRL{crl};
}

} // namespace payment::pki
