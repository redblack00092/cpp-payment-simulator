#pragma once

#include "openssl_utils.hpp"
#include <string>
#include <vector>

/**
 * @file x509_builder.hpp
 * @brief OpenSSL 3.x API를 사용한 X.509 인증서/CRL 프로그래밍 생성
 *
 * 3계층 PKI 구조:
 *   Root CA (4096-bit, pathlen:1)
 *     └── Intermediate CA (2048-bit, pathlen:0)
 *           ├── Terminal 인증서 (clientAuth)
 *           ├── VAN Server 인증서 (serverAuth + SAN)
 *           └── Revoked 테스트용 인증서
 *
 * 사용 예시:
 * @code
 *   auto chain = PkiFactory::build_test_chain();
 *   // chain.terminal_chain_pem: 단말기 cert + inter CA PEM
 *   // chain.van_chain_pem: 서버 cert + inter CA PEM
 *   // chain.inter_crl_revoked_pem: 취소 목록 PEM
 * @endcode
 */

namespace payment::pki {

// ─── 전체 PKI 체인 (PEM 문자열 모음) ──────────────────────────────────────────
struct PkiChain {
    // 개별 인증서 PEM
    std::string root_ca_pem;
    std::string inter_ca_pem;
    std::string terminal_cert_pem;
    std::string terminal_key_pem;
    std::string terminal_revoked_cert_pem;  ///< CRL 테스트용 폐기 인증서
    std::string terminal_revoked_key_pem;
    std::string van_cert_pem;
    std::string van_key_pem;

    // 연결된 체인 PEM (TLS 설정에 직접 사용)
    std::string ca_bundle_pem;              ///< Intermediate CA + Root CA
    std::string terminal_chain_pem;         ///< 단말기 cert + Inter CA (클라이언트 체인)
    std::string terminal_revoked_chain_pem; ///< 폐기 cert + Inter CA
    std::string van_chain_pem;              ///< VAN cert + Inter CA (서버 체인)

    // CRL PEM
    std::string inter_crl_empty_pem;        ///< 빈 CRL (폐기 없음)
    std::string inter_crl_revoked_pem;      ///< terminal_revoked_cert 폐기 포함
};

// ─── PKI 팩토리 ───────────────────────────────────────────────────────────────
class PkiFactory {
public:
    /**
     * 테스트용 전체 PKI 체인을 메모리에서 생성.
     * RSA 키 생성이 포함되므로 수초가 소요될 수 있음.
     * @throws PkiError 생성 실패 시
     */
    static PkiChain build_test_chain();

    // ─── 개별 생성 메서드 ────────────────────────────────────────────────────
    /// RSA 개인키 생성
    static UniqueEVPKey gen_rsa_key(int bits = 2048);

    /// 자체 서명된 Root CA 인증서 생성
    static UniqueX509 make_root_ca(
        EVP_PKEY* key,
        const std::string& cn = "Payment Root CA",
        long serial = 1,
        int days = 3650
    );

    /// Root CA가 서명한 Intermediate CA 인증서 생성
    static UniqueX509 make_inter_ca(
        EVP_PKEY* key,
        X509*     issuer_cert,
        EVP_PKEY* issuer_key,
        const std::string& cn = "Payment Intermediate CA",
        long serial = 2,
        int days = 1825
    );

    /**
     * 단말기 클라이언트 인증서 생성 (extendedKeyUsage: clientAuth)
     * @param serial  인증서 일련번호 (CRL 폐기 시 사용)
     */
    static UniqueX509 make_terminal_cert(
        EVP_PKEY* key,
        X509*     issuer_cert,
        EVP_PKEY* issuer_key,
        const std::string& cn,
        long serial,
        int days = 365
    );

    /**
     * VAN 서버 인증서 생성 (extendedKeyUsage: serverAuth + SubjectAltName)
     * @param sans  SAN 목록 (예: {"DNS:localhost", "IP:127.0.0.1"})
     */
    static UniqueX509 make_server_cert(
        EVP_PKEY* key,
        X509*     issuer_cert,
        EVP_PKEY* issuer_key,
        const std::string& cn,
        const std::vector<std::string>& sans,
        long serial,
        int days = 365
    );

    /**
     * CRL(인증서 폐기 목록) 생성 – Intermediate CA가 서명
     * @param revoked_serials 폐기할 인증서 시리얼 번호 목록
     */
    static UniqueCRL make_crl(
        X509*     issuer_cert,
        EVP_PKEY* issuer_key,
        const std::vector<long>& revoked_serials = {},
        int next_update_days = 30
    );

    // ─── PEM 직렬화 ──────────────────────────────────────────────────────────
    static std::string to_pem(X509*    cert);
    static std::string to_pem(EVP_PKEY* key);
    static std::string to_pem(X509_CRL* crl);

    /// 여러 인증서를 하나의 PEM 문자열로 연결 (체인 용)
    static std::string chain_pem(std::initializer_list<X509*> certs);
};

} // namespace payment::pki
