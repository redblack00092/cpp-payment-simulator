#include "pki/x509_builder.hpp"

#include <openssl/bn.h>
#include <openssl/x509v3.h>
#include <stdexcept>

namespace payment::pki {

// ═══════════════════════════════════════════════════════════════════════════════
// 내부 헬퍼
// ═══════════════════════════════════════════════════════════════════════════════

namespace {

/// X509 확장 추가 – OpenSSL 텍스트 문법 사용
void add_ext(X509* cert, X509* issuer, int nid, const char* value) {
    X509V3_CTX ctx;
    // issuer가 있으면 그것을 issuer로, 없으면 cert 자체(self-signed)
    X509V3_set_ctx(&ctx, issuer ? issuer : cert, cert, nullptr, nullptr, 0);
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
    if (!ext) {
        throw PkiError(std::string("X509V3_EXT_conf_nid failed: NID=")
                       + std::to_string(nid) + " value=" + value);
    }
    X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);
}

/// X509 기본 필드 설정 (버전, 시리얼, 유효기간)
void init_cert(X509* cert, long serial, int days) {
    X509_set_version(cert, X509_VERSION_3);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), serial);
    X509_gmtime_adj(X509_get_notBefore(cert), 0);
    X509_gmtime_adj(X509_get_notAfter(cert), static_cast<long>(days) * 86400L);
}

/// X509 Subject/Issuer 이름 설정
void set_name(X509_NAME* name, const std::string& cn) {
    X509_NAME_add_entry_by_txt(name, "C",  MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("KR"), -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "O",  MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("Payment Simulator"), -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1, 0);
}

} // anonymous namespace

// ═══════════════════════════════════════════════════════════════════════════════
// PkiFactory 구현
// ═══════════════════════════════════════════════════════════════════════════════

UniqueEVPKey PkiFactory::gen_rsa_key(int bits) {
    UniqueEVPKeyCtx ctx{EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr)};
    if (!ctx) throw PkiError("EVP_PKEY_CTX_new_id failed");

    if (EVP_PKEY_keygen_init(ctx.get()) <= 0)
        throw PkiError("EVP_PKEY_keygen_init failed");

    if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx.get(), bits) <= 0)
        throw PkiError("EVP_PKEY_CTX_set_rsa_keygen_bits(" + std::to_string(bits) + ") failed");

    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen(ctx.get(), &pkey) <= 0)
        throw PkiError("EVP_PKEY_keygen failed");

    return UniqueEVPKey{pkey};
}

UniqueX509 PkiFactory::make_root_ca(EVP_PKEY* key, const std::string& cn,
                                     long serial, int days) {
    UniqueX509 cert{X509_new()};
    if (!cert) throw PkiError("X509_new failed");

    init_cert(cert.get(), serial, days);

    // Subject = Issuer (자체 서명)
    set_name(X509_get_subject_name(cert.get()), cn);
    X509_set_issuer_name(cert.get(), X509_get_subject_name(cert.get()));
    X509_set_pubkey(cert.get(), key);

    // 확장: SKID, BasicConstraints (CA:TRUE, pathlen:1), KeyUsage
    // 자체 서명이므로 issuer=cert 자신
    add_ext(cert.get(), nullptr, NID_subject_key_identifier,   "hash");
    add_ext(cert.get(), nullptr, NID_basic_constraints,        "critical,CA:TRUE,pathlen:1");
    add_ext(cert.get(), nullptr, NID_key_usage,                "critical,keyCertSign,cRLSign");

    if (X509_sign(cert.get(), key, EVP_sha256()) == 0)
        throw PkiError("X509_sign failed for Root CA");

    return cert;
}

UniqueX509 PkiFactory::make_inter_ca(EVP_PKEY* key, X509* issuer_cert,
                                      EVP_PKEY* issuer_key, const std::string& cn,
                                      long serial, int days) {
    UniqueX509 cert{X509_new()};
    if (!cert) throw PkiError("X509_new failed");

    init_cert(cert.get(), serial, days);

    set_name(X509_get_subject_name(cert.get()), cn);
    X509_set_issuer_name(cert.get(), X509_get_subject_name(issuer_cert));
    X509_set_pubkey(cert.get(), key);

    // 확장: SKID, AKID (from Root CA), BasicConstraints, KeyUsage
    add_ext(cert.get(), issuer_cert, NID_subject_key_identifier,   "hash");
    add_ext(cert.get(), issuer_cert, NID_authority_key_identifier, "keyid:always,issuer");
    add_ext(cert.get(), issuer_cert, NID_basic_constraints,        "critical,CA:TRUE,pathlen:0");
    add_ext(cert.get(), issuer_cert, NID_key_usage,                "critical,keyCertSign,cRLSign");

    if (X509_sign(cert.get(), issuer_key, EVP_sha256()) == 0)
        throw PkiError("X509_sign failed for Intermediate CA");

    return cert;
}

UniqueX509 PkiFactory::make_terminal_cert(EVP_PKEY* key, X509* issuer_cert,
                                           EVP_PKEY* issuer_key,
                                           const std::string& cn,
                                           long serial, int days) {
    UniqueX509 cert{X509_new()};
    if (!cert) throw PkiError("X509_new failed");

    init_cert(cert.get(), serial, days);

    set_name(X509_get_subject_name(cert.get()), cn);
    X509_set_issuer_name(cert.get(), X509_get_subject_name(issuer_cert));
    X509_set_pubkey(cert.get(), key);

    add_ext(cert.get(), issuer_cert, NID_subject_key_identifier,   "hash");
    add_ext(cert.get(), issuer_cert, NID_authority_key_identifier, "keyid:always,issuer");
    add_ext(cert.get(), issuer_cert, NID_basic_constraints,        "critical,CA:FALSE");
    add_ext(cert.get(), issuer_cert, NID_key_usage,                "critical,digitalSignature");
    add_ext(cert.get(), issuer_cert, NID_ext_key_usage,            "clientAuth");

    if (X509_sign(cert.get(), issuer_key, EVP_sha256()) == 0)
        throw PkiError("X509_sign failed for terminal cert CN=" + cn);

    return cert;
}

UniqueX509 PkiFactory::make_server_cert(EVP_PKEY* key, X509* issuer_cert,
                                         EVP_PKEY* issuer_key,
                                         const std::string& cn,
                                         const std::vector<std::string>& sans,
                                         long serial, int days) {
    UniqueX509 cert{X509_new()};
    if (!cert) throw PkiError("X509_new failed");

    init_cert(cert.get(), serial, days);

    set_name(X509_get_subject_name(cert.get()), cn);
    X509_set_issuer_name(cert.get(), X509_get_subject_name(issuer_cert));
    X509_set_pubkey(cert.get(), key);

    add_ext(cert.get(), issuer_cert, NID_subject_key_identifier,   "hash");
    add_ext(cert.get(), issuer_cert, NID_authority_key_identifier, "keyid:always,issuer");
    add_ext(cert.get(), issuer_cert, NID_basic_constraints,        "critical,CA:FALSE");
    add_ext(cert.get(), issuer_cert, NID_key_usage,                "critical,digitalSignature,keyEncipherment");
    add_ext(cert.get(), issuer_cert, NID_ext_key_usage,            "serverAuth");

    // SubjectAltName (서버 인증서에 필수)
    if (!sans.empty()) {
        std::string san_str;
        for (const auto& s : sans) {
            if (!san_str.empty()) san_str += ',';
            san_str += s;
        }
        add_ext(cert.get(), issuer_cert, NID_subject_alt_name, san_str.c_str());
    }

    if (X509_sign(cert.get(), issuer_key, EVP_sha256()) == 0)
        throw PkiError("X509_sign failed for server cert CN=" + cn);

    return cert;
}

UniqueCRL PkiFactory::make_crl(X509* issuer_cert, EVP_PKEY* issuer_key,
                                const std::vector<long>& revoked_serials,
                                int next_update_days) {
    UniqueCRL crl{X509_CRL_new()};
    if (!crl) throw PkiError("X509_CRL_new failed");

    // Version 2 CRL (X509_CRL_VERSION_2 = 1, 0-indexed)
    X509_CRL_set_version(crl.get(), 1);

    // Issuer = Intermediate CA subject
    X509_CRL_set_issuer_name(crl.get(), X509_get_subject_name(issuer_cert));

    // 시간 설정
    UniqueASN1Time t{ASN1_TIME_new()};
    X509_gmtime_adj(t.get(), 0);
    X509_CRL_set1_lastUpdate(crl.get(), t.get());
    X509_gmtime_adj(t.get(), static_cast<long>(next_update_days) * 86400L);
    X509_CRL_set1_nextUpdate(crl.get(), t.get());

    // 폐기 항목 추가
    for (long sn : revoked_serials) {
        // X509_REVOKED: X509_CRL_add0_revoked이 ownership을 가져감
        X509_REVOKED* revoked = X509_REVOKED_new();
        if (!revoked) throw PkiError("X509_REVOKED_new failed");

        // 시리얼 번호 설정
        ASN1_INTEGER* asn1_sn = ASN1_INTEGER_new();
        ASN1_INTEGER_set(asn1_sn, sn);
        X509_REVOKED_set_serialNumber(revoked, asn1_sn);
        ASN1_INTEGER_free(asn1_sn);

        // 폐기 일시 = 현재
        UniqueASN1Time rev_time{ASN1_TIME_new()};
        X509_gmtime_adj(rev_time.get(), 0);
        X509_REVOKED_set_revocationDate(revoked, rev_time.get());

        // CRL에 추가 (ownership 이전)
        X509_CRL_add0_revoked(crl.get(), revoked);
    }

    X509_CRL_sort(crl.get());

    // AKID 확장
    {
        X509V3_CTX ctx;
        X509V3_set_ctx(&ctx, issuer_cert, nullptr, nullptr, crl.get(), 0);
        X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx,
                                                    NID_authority_key_identifier,
                                                    "keyid:always");
        if (ext) {
            X509_CRL_add_ext(crl.get(), ext, -1);
            X509_EXTENSION_free(ext);
        }
    }

    if (X509_CRL_sign(crl.get(), issuer_key, EVP_sha256()) == 0)
        throw PkiError("X509_CRL_sign failed");

    return crl;
}

// ─── PEM 직렬화 ───────────────────────────────────────────────────────────────

std::string PkiFactory::to_pem(X509* cert) {
    UniqueBIO bio{BIO_new(BIO_s_mem())};
    if (!PEM_write_bio_X509(bio.get(), cert))
        throw PkiError("PEM_write_bio_X509 failed");
    return bio_to_string(bio.get());
}

std::string PkiFactory::to_pem(EVP_PKEY* key) {
    UniqueBIO bio{BIO_new(BIO_s_mem())};
    // 암호화 없이 저장 (포트폴리오용 – 운영환경에서는 passphrase 필요)
    if (!PEM_write_bio_PrivateKey(bio.get(), key, nullptr, nullptr, 0, nullptr, nullptr))
        throw PkiError("PEM_write_bio_PrivateKey failed");
    return bio_to_string(bio.get());
}

std::string PkiFactory::to_pem(X509_CRL* crl) {
    UniqueBIO bio{BIO_new(BIO_s_mem())};
    if (!PEM_write_bio_X509_CRL(bio.get(), crl))
        throw PkiError("PEM_write_bio_X509_CRL failed");
    return bio_to_string(bio.get());
}

std::string PkiFactory::chain_pem(std::initializer_list<X509*> certs) {
    std::string result;
    for (X509* cert : certs) {
        result += to_pem(cert);
    }
    return result;
}

// ─── build_test_chain ─────────────────────────────────────────────────────────

PkiChain PkiFactory::build_test_chain() {
    PkiChain chain;

    // ── 키 생성 (2048-bit RSA) ──────────────────────────────────────────────
    auto root_key     = gen_rsa_key(2048);
    auto inter_key    = gen_rsa_key(2048);
    auto terminal_key = gen_rsa_key(2048);
    auto revoked_key  = gen_rsa_key(2048);
    auto van_key      = gen_rsa_key(2048);

    // ── 인증서 생성 ────────────────────────────────────────────────────────
    // Root CA (serial=1)
    auto root_cert = make_root_ca(root_key.get(), "Payment Root CA", 1, 3650);

    // Intermediate CA (serial=2, signed by Root)
    auto inter_cert = make_inter_ca(inter_key.get(), root_cert.get(), root_key.get(),
                                     "Payment Intermediate CA", 2, 1825);

    // 단말기 정상 인증서 (serial=100)
    auto terminal_cert = make_terminal_cert(terminal_key.get(),
                                            inter_cert.get(), inter_key.get(),
                                            "Terminal-001", 100, 365);

    // 단말기 폐기 인증서 (serial=999) – CRL 테스트용
    auto revoked_cert = make_terminal_cert(revoked_key.get(),
                                           inter_cert.get(), inter_key.get(),
                                           "Terminal-REVOKED", 999, 365);

    // VAN 서버 인증서 (serial=200, serverAuth, SAN=localhost/127.0.0.1)
    auto van_cert = make_server_cert(van_key.get(),
                                     inter_cert.get(), inter_key.get(),
                                     "VAN Server",
                                     {"DNS:localhost", "IP:127.0.0.1"},
                                     200, 365);

    // ── CRL 생성 ───────────────────────────────────────────────────────────
    // 빈 CRL (정상 단말기용 서버에서 사용)
    auto crl_empty = make_crl(inter_cert.get(), inter_key.get(), {});
    // 폐기 CRL (serial 999 포함 – revoked_cert 폐기)
    auto crl_revoked = make_crl(inter_cert.get(), inter_key.get(), {999});

    // ── PEM 문자열로 변환 ──────────────────────────────────────────────────
    chain.root_ca_pem               = to_pem(root_cert.get());
    chain.inter_ca_pem              = to_pem(inter_cert.get());
    chain.terminal_cert_pem         = to_pem(terminal_cert.get());
    chain.terminal_key_pem          = to_pem(terminal_key.get());
    chain.terminal_revoked_cert_pem = to_pem(revoked_cert.get());
    chain.terminal_revoked_key_pem  = to_pem(revoked_key.get());
    chain.van_cert_pem              = to_pem(van_cert.get());
    chain.van_key_pem               = to_pem(van_key.get());

    // CA 번들: Intermediate + Root (클라이언트/서버 검증용)
    chain.ca_bundle_pem             = chain_pem({inter_cert.get(), root_cert.get()});

    // 인증서 체인: leaf + Intermediate (TLS 핸드셰이크에서 전송)
    chain.terminal_chain_pem        = chain_pem({terminal_cert.get(), inter_cert.get()});
    chain.terminal_revoked_chain_pem= chain_pem({revoked_cert.get(), inter_cert.get()});
    chain.van_chain_pem             = chain_pem({van_cert.get(), inter_cert.get()});

    chain.inter_crl_empty_pem       = to_pem(crl_empty.get());
    chain.inter_crl_revoked_pem     = to_pem(crl_revoked.get());

    return chain;
}

} // namespace payment::pki
