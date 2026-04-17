#pragma once

#include "openssl_utils.hpp"
#include <string>

/**
 * @file tls_context.hpp
 * @brief SSL_CTX RAII 래퍼 – mTLS 설정 담당
 *
 * mTLS (mutual TLS) 설정:
 *   - 서버: 클라이언트 인증서 요구 + CA 검증 + CRL 체크
 *   - 클라이언트: 서버 인증서 검증 + 자신의 인증서 제시
 *
 * 최소 TLS 버전: TLS 1.2
 *
 * 사용 예시:
 * @code
 *   auto server_ctx = TlsContext::make_server(
 *       chain.van_chain_pem,
 *       chain.van_key_pem,
 *       chain.ca_bundle_pem,
 *       chain.inter_crl_empty_pem
 *   );
 *   auto client_ctx = TlsContext::make_client(
 *       chain.terminal_chain_pem,
 *       chain.terminal_key_pem,
 *       chain.ca_bundle_pem
 *   );
 * @endcode
 */

namespace payment::pki {

class TlsContext {
public:
    // ─── 팩토리 메서드 ────────────────────────────────────────────────────────
    /**
     * 서버용 SSL_CTX 생성.
     * - 클라이언트 인증서 강제 요구 (SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT)
     * - CRL 체크 활성화 (crl_pem 비어 있지 않은 경우)
     *
     * @param cert_chain_pem  서버 인증서 + Intermediate CA PEM (연결)
     * @param privkey_pem     서버 개인키 PEM
     * @param ca_bundle_pem   클라이언트 검증용 CA 번들 (Intermediate + Root)
     * @param crl_pem         폐기 목록 PEM (빈 문자열이면 CRL 체크 비활성화)
     * @throws PkiError 설정 실패 시
     */
    static TlsContext make_server(
        const std::string& cert_chain_pem,
        const std::string& privkey_pem,
        const std::string& ca_bundle_pem,
        const std::string& crl_pem = ""
    );

    /**
     * 클라이언트용 SSL_CTX 생성.
     * - 서버 인증서 검증 활성화
     * - 클라이언트 인증서 제시 (mTLS)
     *
     * @param cert_chain_pem  클라이언트 인증서 + Intermediate CA PEM
     * @param privkey_pem     클라이언트 개인키 PEM
     * @param ca_bundle_pem   서버 검증용 CA 번들
     * @throws PkiError 설정 실패 시
     */
    static TlsContext make_client(
        const std::string& cert_chain_pem,
        const std::string& privkey_pem,
        const std::string& ca_bundle_pem
    );

    // ─── 접근자 ──────────────────────────────────────────────────────────────
    SSL_CTX* get() noexcept { return ctx_.get(); }
    const SSL_CTX* get() const noexcept { return ctx_.get(); }
    bool valid() const noexcept { return ctx_ != nullptr; }

    /**
     * CRL을 런타임에 교체/추가.
     * CRL 체크 플래그도 자동으로 활성화.
     * @param crl_pem  새로운 CRL PEM 문자열
     */
    void load_crl(const std::string& crl_pem);

private:
    explicit TlsContext(UniqueSSLCTX ctx) : ctx_(std::move(ctx)) {}

    UniqueSSLCTX ctx_;
};

} // namespace payment::pki
