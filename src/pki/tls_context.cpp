#include "pki/tls_context.hpp"

namespace payment::pki {

// ─── 내부 헬퍼 ────────────────────────────────────────────────────────────────
namespace {

/// PEM 체인 스트링에서 SSL_CTX에 인증서 + 체인 로드
void load_cert_chain_impl(SSL_CTX* ctx, const std::string& cert_chain_pem,
                           const std::string& privkey_pem) {
    UniqueBIO bio{BIO_new_mem_buf(cert_chain_pem.data(),
                                   static_cast<int>(cert_chain_pem.size()))};
    if (!bio) throw PkiError("BIO_new_mem_buf failed");

    // 첫 번째 인증서 = leaf cert
    UniqueX509 leaf{PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)};
    if (!leaf) throw PkiError("Failed to read leaf certificate from PEM chain");

    if (SSL_CTX_use_certificate(ctx, leaf.get()) != 1)
        throw PkiError("SSL_CTX_use_certificate failed");

    // 나머지 = chain certs (Intermediate, Root 등)
    // add_extra_chain_cert는 ownership을 가져감 – X509_free 금지!
    X509* chain_cert = nullptr;
    while ((chain_cert = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)) != nullptr) {
        if (SSL_CTX_add_extra_chain_cert(ctx, chain_cert) != 1) {
            X509_free(chain_cert);  // 실패 시에만 직접 해제
            throw PkiError("SSL_CTX_add_extra_chain_cert failed");
        }
        // 성공: SSL_CTX가 ownership 보유 – 해제 금지
    }

    // 개인키 로드
    UniqueBIO key_bio{BIO_new_mem_buf(privkey_pem.data(),
                                       static_cast<int>(privkey_pem.size()))};
    UniqueEVPKey pkey{PEM_read_bio_PrivateKey(key_bio.get(), nullptr, nullptr, nullptr)};
    if (!pkey) throw PkiError("Failed to read private key from PEM");

    if (SSL_CTX_use_PrivateKey(ctx, pkey.get()) != 1)
        throw PkiError("SSL_CTX_use_PrivateKey failed");

    if (SSL_CTX_check_private_key(ctx) != 1)
        throw PkiError("Private key does not match certificate");
}

/// CA 번들 PEM을 X509_STORE에 추가 (서버/클라이언트 검증용)
void load_ca_bundle_impl(SSL_CTX* ctx, const std::string& ca_bundle_pem) {
    X509_STORE* store = SSL_CTX_get_cert_store(ctx);
    if (!store) throw PkiError("SSL_CTX_get_cert_store failed");

    UniqueBIO bio{BIO_new_mem_buf(ca_bundle_pem.data(),
                                   static_cast<int>(ca_bundle_pem.size()))};
    if (!bio) throw PkiError("BIO_new_mem_buf failed for CA bundle");

    X509* ca_cert = nullptr;
    int count = 0;
    while ((ca_cert = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)) != nullptr) {
        if (X509_STORE_add_cert(store, ca_cert) != 1) {
            // ERR_PACK(ERR_LIB_X509, 0, X509_R_CERT_ALREADY_IN_HASH_TABLE)은 무시
            unsigned long err = ERR_peek_last_error();
            if (ERR_GET_REASON(err) != X509_R_CERT_ALREADY_IN_HASH_TABLE) {
                X509_free(ca_cert);
                throw PkiError("X509_STORE_add_cert failed");
            }
            ERR_clear_error();
        }
        X509_free(ca_cert);
        ++count;
    }
    if (count == 0) throw PkiError("No CA certificates found in bundle");
}

} // anonymous namespace

// ═══════════════════════════════════════════════════════════════════════════════
// TlsContext 구현
// ═══════════════════════════════════════════════════════════════════════════════

TlsContext TlsContext::make_server(const std::string& cert_chain_pem,
                                    const std::string& privkey_pem,
                                    const std::string& ca_bundle_pem,
                                    const std::string& crl_pem) {
    UniqueSSLCTX ctx{SSL_CTX_new(TLS_server_method())};
    if (!ctx) throw PkiError("SSL_CTX_new(TLS_server_method) failed");

    // TLS 1.2 고정: 클라이언트 인증서 검증이 핸드셰이크 중 동기적으로 완료됨
    // TLS 1.3에서는 SSL_accept() 반환 후에 검증이 완료될 수 있어 테스트 불안정
    SSL_CTX_set_min_proto_version(ctx.get(), TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx.get(), TLS1_2_VERSION);

    // 서버 인증서 + 체인 + 개인키
    load_cert_chain_impl(ctx.get(), cert_chain_pem, privkey_pem);

    // CA 번들 로드 (클라이언트 인증서 검증용)
    load_ca_bundle_impl(ctx.get(), ca_bundle_pem);

    // mTLS: 클라이언트 인증서 강제 요구
    SSL_CTX_set_verify(ctx.get(),
                       SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                       nullptr);

    TlsContext result{std::move(ctx)};

    // CRL 체크 활성화 (crl_pem이 있을 때만)
    if (!crl_pem.empty()) {
        result.load_crl(crl_pem);
    }

    return result;
}

TlsContext TlsContext::make_client(const std::string& cert_chain_pem,
                                    const std::string& privkey_pem,
                                    const std::string& ca_bundle_pem) {
    UniqueSSLCTX ctx{SSL_CTX_new(TLS_client_method())};
    if (!ctx) throw PkiError("SSL_CTX_new(TLS_client_method) failed");

    SSL_CTX_set_min_proto_version(ctx.get(), TLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx.get(), TLS1_2_VERSION);

    // 클라이언트 인증서 + 체인 + 개인키 (mTLS)
    load_cert_chain_impl(ctx.get(), cert_chain_pem, privkey_pem);

    // CA 번들 로드 (서버 인증서 검증용)
    load_ca_bundle_impl(ctx.get(), ca_bundle_pem);

    // 서버 인증서 검증 활성화
    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);

    return TlsContext{std::move(ctx)};
}

void TlsContext::load_crl(const std::string& crl_pem) {
    if (!ctx_) throw PkiError("TlsContext not initialized");

    UniqueBIO bio{BIO_new_mem_buf(crl_pem.data(), static_cast<int>(crl_pem.size()))};
    UniqueCRL crl{PEM_read_bio_X509_CRL(bio.get(), nullptr, nullptr, nullptr)};
    if (!crl) throw PkiError("Failed to parse CRL PEM");

    X509_STORE* store = SSL_CTX_get_cert_store(ctx_.get());
    if (!store) throw PkiError("SSL_CTX_get_cert_store failed");

    if (X509_STORE_add_crl(store, crl.get()) != 1)
        throw PkiError("X509_STORE_add_crl failed");

    // CRL 체크 플래그: 단말기(leaf) 인증서만 CRL 검사
    // X509_V_FLAG_CRL_CHECK_ALL은 체인의 모든 CA에 대한 CRL을 요구하므로
    // Root CA CRL 없이 사용하면 검증 실패. 실무에서는 Root CA CRL도 배포해야 함.
    X509_STORE_set_flags(store, X509_V_FLAG_CRL_CHECK);
}


} // namespace payment::pki
