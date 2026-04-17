#include "iso8583/message.hpp"
#include "network/terminal_client.hpp"
#include "network/van_server.hpp"
#include "pki/tls_context.hpp"
#include "pki/x509_builder.hpp"

#include <gtest/gtest.h>
#include <chrono>
#include <thread>

using namespace payment;

// ═══════════════════════════════════════════════════════════════════════════════
// 테스트 픽스처 – PKI 체인 한 번만 생성 (전체 테스트 공유)
// ═══════════════════════════════════════════════════════════════════════════════

class MtlsFixture : public testing::Test {
protected:
    static void SetUpTestSuite() {
        // RSA 2048-bit 키 5개 생성 → 수 초 소요
        chain_ = new pki::PkiChain(pki::PkiFactory::build_test_chain());
    }

    static void TearDownTestSuite() {
        delete chain_;
        chain_ = nullptr;
    }

    static pki::PkiChain* chain_;
};

pki::PkiChain* MtlsFixture::chain_ = nullptr;

// ─── 테스트용 ISO 8583 승인 요청 메시지 생성 ─────────────────────────────────
static iso8583::Message make_auth_request() {
    iso8583::Message req(iso8583::mti::AUTH_REQ);
    req.set_pan("4111111111111111");
    req.set_field(3,  "000000");
    req.set_field(4,  "000000010000");
    req.set_field(7,  "0415120000");
    req.set_field(11, "000001");
    req.set_field(12, "120000");
    req.set_field(13, "0415");
    req.set_field(37, "RETREF000001");
    req.set_field(41, "TID00001");
    req.set_field(49, "410");
    return req;
}

// ═══════════════════════════════════════════════════════════════════════════════
// PKI 체인 생성 검증
// ═══════════════════════════════════════════════════════════════════════════════

TEST_F(MtlsFixture, PkiChain_Generated) {
    ASSERT_NE(chain_, nullptr);
    EXPECT_FALSE(chain_->root_ca_pem.empty());
    EXPECT_FALSE(chain_->inter_ca_pem.empty());
    EXPECT_FALSE(chain_->terminal_cert_pem.empty());
    EXPECT_FALSE(chain_->terminal_key_pem.empty());
    EXPECT_FALSE(chain_->van_cert_pem.empty());
    EXPECT_FALSE(chain_->van_key_pem.empty());
    EXPECT_FALSE(chain_->ca_bundle_pem.empty());
    EXPECT_FALSE(chain_->inter_crl_empty_pem.empty());
    EXPECT_FALSE(chain_->inter_crl_revoked_pem.empty());
}

TEST_F(MtlsFixture, PkiChain_CertsArePEM) {
    // PEM은 반드시 "-----BEGIN CERTIFICATE-----"로 시작
    EXPECT_EQ(chain_->root_ca_pem.substr(0, 27), "-----BEGIN CERTIFICATE-----");
    EXPECT_EQ(chain_->inter_ca_pem.substr(0, 27), "-----BEGIN CERTIFICATE-----");
    EXPECT_EQ(chain_->terminal_cert_pem.substr(0, 27), "-----BEGIN CERTIFICATE-----");
    // 개인키는 "-----BEGIN "으로 시작
    EXPECT_EQ(chain_->terminal_key_pem.substr(0, 11), "-----BEGIN ");
    // CRL
    EXPECT_EQ(chain_->inter_crl_empty_pem.substr(0, 19), "-----BEGIN X509 CRL");
}

TEST_F(MtlsFixture, PkiChain_CABundleContainsBothCerts) {
    // CA bundle에 Intermediate + Root 두 인증서가 포함되어야 함
    size_t count = 0;
    size_t pos = 0;
    while ((pos = chain_->ca_bundle_pem.find("-----BEGIN CERTIFICATE-----", pos)) != std::string::npos) {
        ++count;
        ++pos;
    }
    EXPECT_EQ(count, 2u);  // Intermediate + Root
}

// ═══════════════════════════════════════════════════════════════════════════════
// TlsContext 생성 검증
// ═══════════════════════════════════════════════════════════════════════════════

TEST_F(MtlsFixture, TlsContext_ServerCreation) {
    EXPECT_NO_THROW({
        auto ctx = pki::TlsContext::make_server(
            chain_->van_chain_pem,
            chain_->van_key_pem,
            chain_->ca_bundle_pem,
            chain_->inter_crl_empty_pem
        );
        EXPECT_TRUE(ctx.valid());
    });
}

TEST_F(MtlsFixture, TlsContext_ClientCreation) {
    EXPECT_NO_THROW({
        auto ctx = pki::TlsContext::make_client(
            chain_->terminal_chain_pem,
            chain_->terminal_key_pem,
            chain_->ca_bundle_pem
        );
        EXPECT_TRUE(ctx.valid());
    });
}

TEST_F(MtlsFixture, TlsContext_InvalidCert_ThrowsPkiError) {
    EXPECT_THROW(
        pki::TlsContext::make_server(
            "INVALID PEM DATA",  // 잘못된 PEM
            chain_->van_key_pem,
            chain_->ca_bundle_pem
        ),
        pki::PkiError
    );
}

// ═══════════════════════════════════════════════════════════════════════════════
// mTLS 통합 테스트 – 서버/클라이언트 실제 연결
// ═══════════════════════════════════════════════════════════════════════════════

/// 테스트용 VanServer RAII 래퍼
struct TestServer {
    explicit TestServer(pki::TlsContext ctx) {
        server = std::make_unique<network::VanServer>(std::move(ctx), 0);
        server->start();
        EXPECT_TRUE(server->wait_ready(3000));
    }
    ~TestServer() { server->stop(); }
    std::unique_ptr<network::VanServer> server;
};

// ─── 케이스 1: 정상 연결 – 0200 요청 → 0210 응답 ─────────────────────────────
TEST_F(MtlsFixture, Integration_AuthRequest_Success) {
    // 서버: empty CRL (정상 단말기 허용)
    TestServer srv{
        pki::TlsContext::make_server(
            chain_->van_chain_pem,
            chain_->van_key_pem,
            chain_->ca_bundle_pem,
            chain_->inter_crl_empty_pem
        )
    };

    // 클라이언트: 정상 단말기 인증서
    network::TerminalClient client{
        pki::TlsContext::make_client(
            chain_->terminal_chain_pem,
            chain_->terminal_key_pem,
            chain_->ca_bundle_pem
        )
    };

    // 연결
    ASSERT_TRUE(client.connect("127.0.0.1", srv.server->port()))
        << "Connection failed: " << client.last_error();

    EXPECT_TRUE(client.is_connected());

    // 서버 인증서 CN 확인
    EXPECT_EQ(client.peer_cn(), "VAN Server");

    // ISO 8583 0200 전송 → 0210 응답 수신
    auto req = make_auth_request();
    auto resp_bytes = client.send_recv(req.serialize());

    iso8583::Message resp;
    resp.deserialize(resp_bytes.data(), static_cast<int>(resp_bytes.size()));

    EXPECT_EQ(resp.mti(), "0210");
    EXPECT_EQ(resp.get_field(39).value_or(""), "00");
    EXPECT_EQ(resp.get_field(38).value_or(""), "APPR01");
}

// ─── 케이스 2: 취소 요청 – 0420 → 0430 ──────────────────────────────────────
TEST_F(MtlsFixture, Integration_ReversalRequest_Success) {
    TestServer srv{
        pki::TlsContext::make_server(
            chain_->van_chain_pem,
            chain_->van_key_pem,
            chain_->ca_bundle_pem,
            chain_->inter_crl_empty_pem
        )
    };

    network::TerminalClient client{
        pki::TlsContext::make_client(
            chain_->terminal_chain_pem,
            chain_->terminal_key_pem,
            chain_->ca_bundle_pem
        )
    };

    ASSERT_TRUE(client.connect("127.0.0.1", srv.server->port()));

    iso8583::Message rev(iso8583::mti::REVERSAL_REQ);
    rev.set_pan("4111111111111111");
    rev.set_field(3,  "000000");
    rev.set_field(4,  "000000010000");
    rev.set_field(11, "000002");
    rev.set_field(37, "RETREF000002");
    rev.set_field(41, "TID00001");
    rev.set_field(49, "410");

    auto resp_bytes = client.send_recv(rev.serialize());

    iso8583::Message resp;
    resp.deserialize(resp_bytes.data(), static_cast<int>(resp_bytes.size()));

    EXPECT_EQ(resp.mti(), "0430");
    EXPECT_EQ(resp.get_field(39).value_or(""), "00");
}

// ─── 케이스 3: 폐기된 인증서 거부 ────────────────────────────────────────────
TEST_F(MtlsFixture, Integration_RevokedCert_Rejected) {
    // 서버: revoked CRL (serial 999 폐기)
    TestServer srv{
        pki::TlsContext::make_server(
            chain_->van_chain_pem,
            chain_->van_key_pem,
            chain_->ca_bundle_pem,
            chain_->inter_crl_revoked_pem  // ← 폐기 CRL
        )
    };

    // 클라이언트: 폐기된 인증서 사용 (serial=999)
    network::TerminalClient revoked_client{
        pki::TlsContext::make_client(
            chain_->terminal_revoked_chain_pem,  // ← 폐기된 체인
            chain_->terminal_revoked_key_pem,
            chain_->ca_bundle_pem
        )
    };

    // 핸드셰이크 실패 예상
    bool connected = revoked_client.connect("127.0.0.1", srv.server->port());
    EXPECT_FALSE(connected)
        << "Revoked certificate should be rejected, but connection succeeded";

    // 오류 메시지에 "revoked" 관련 내용 포함 확인
    if (!connected) {
        std::string err = revoked_client.last_error();
        // "certificate revoked" 또는 "CERT_REVOKED" 포함 여부 확인
        bool has_revoke_info = (err.find("revoked") != std::string::npos)
                            || (err.find("REVOKED") != std::string::npos)
                            || (err.find("23") != std::string::npos);  // X509_V_ERR_CERT_REVOKED=23
        EXPECT_TRUE(has_revoke_info)
            << "Expected revocation error, got: " << err;
    }
}

// ─── 케이스 4: 잘못된 CA 체인 거부 ──────────────────────────────────────────
TEST_F(MtlsFixture, Integration_WrongCA_Rejected) {
    // 별도 CA 체인 생성 (공격자 체인)
    auto attacker_chain = pki::PkiFactory::build_test_chain();

    // 서버: 원래 CA 번들로 설정
    TestServer srv{
        pki::TlsContext::make_server(
            chain_->van_chain_pem,
            chain_->van_key_pem,
            chain_->ca_bundle_pem,         // ← 원래 CA
            chain_->inter_crl_empty_pem
        )
    };

    // 클라이언트: 공격자 CA가 발급한 인증서
    network::TerminalClient attacker_client{
        pki::TlsContext::make_client(
            attacker_chain.terminal_chain_pem,  // ← 다른 CA 발급
            attacker_chain.terminal_key_pem,
            chain_->ca_bundle_pem               // ← 검증용은 원래 CA
        )
    };

    // 서버가 공격자 인증서를 신뢰하지 않으므로 핸드셰이크 실패 예상
    bool connected = attacker_client.connect("127.0.0.1", srv.server->port());
    EXPECT_FALSE(connected)
        << "Certificate from unknown CA should be rejected";
}

// ─── 케이스 5: CRL 없이 정상 연결 (CRL 체크 비활성화) ───────────────────────
TEST_F(MtlsFixture, Integration_NoCRL_ServerSideOptional) {
    // 서버: CRL 없음 (crl_pem = "")
    TestServer srv{
        pki::TlsContext::make_server(
            chain_->van_chain_pem,
            chain_->van_key_pem,
            chain_->ca_bundle_pem
            // CRL 없음 → CRL 체크 비활성화
        )
    };

    network::TerminalClient client{
        pki::TlsContext::make_client(
            chain_->terminal_chain_pem,
            chain_->terminal_key_pem,
            chain_->ca_bundle_pem
        )
    };

    // CRL 없으면 revoked cert도 연결 가능 (CRL 체크 비활성화)
    EXPECT_TRUE(client.connect("127.0.0.1", srv.server->port()));
    EXPECT_TRUE(client.is_connected());
}

// ─── 케이스 6: 연결 횟수 카운터 ─────────────────────────────────────────────
TEST_F(MtlsFixture, Integration_ConnectionCounter) {
    TestServer srv{
        pki::TlsContext::make_server(
            chain_->van_chain_pem,
            chain_->van_key_pem,
            chain_->ca_bundle_pem,
            chain_->inter_crl_empty_pem
        )
    };

    EXPECT_EQ(srv.server->connection_count(), 0);

    for (int i = 0; i < 3; ++i) {
        network::TerminalClient client{
            pki::TlsContext::make_client(
                chain_->terminal_chain_pem,
                chain_->terminal_key_pem,
                chain_->ca_bundle_pem
            )
        };
        ASSERT_TRUE(client.connect("127.0.0.1", srv.server->port()));

        auto req = make_auth_request();
        auto resp = client.send_recv(req.serialize());
        EXPECT_FALSE(resp.empty());

        client.disconnect();
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }

    EXPECT_EQ(srv.server->connection_count(), 3);
}
