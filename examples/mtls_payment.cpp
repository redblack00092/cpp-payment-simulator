/**
 * @file mtls_payment.cpp
 * @brief mTLS 결제 흐름 통합 데모
 *
 * 시뮬레이션 흐름:
 *   1. PKI 체인 생성 (Root CA → Intermediate CA → 단말기/VAN 인증서)
 *   2. VAN 서버 시작 (mTLS, CRL 체크 활성화)
 *   3. 단말기 연결 → 승인 요청(0200) 전송 → 승인 응답(0210) 수신
 *   4. 취소 요청(0420) 전송 → 취소 응답(0430) 수신
 *   5. 폐기 인증서로 재접속 시도 → 거부 확인
 */

#include "iso8583/message.hpp"
#include "network/terminal_client.hpp"
#include "network/van_server.hpp"
#include "pki/tls_context.hpp"
#include "pki/x509_builder.hpp"

#include <chrono>
#include <iostream>
#include <string>
#include <thread>

using namespace payment;

static void print_cert_chain_info(const pki::PkiChain& chain) {
    auto count_certs = [](const std::string& pem) {
        int n = 0;
        size_t pos = 0;
        while ((pos = pem.find("-----BEGIN CERTIFICATE-----", pos)) != std::string::npos) { ++n; ++pos; }
        return n;
    };

    std::cout << "  Root CA cert   : " << (chain.root_ca_pem.empty() ? "MISSING" : "OK") << "\n"
              << "  Inter CA cert  : " << (chain.inter_ca_pem.empty() ? "MISSING" : "OK") << "\n"
              << "  Terminal chain : " << count_certs(chain.terminal_chain_pem) << " certs\n"
              << "  VAN chain      : " << count_certs(chain.van_chain_pem) << " certs\n"
              << "  CA bundle      : " << count_certs(chain.ca_bundle_pem) << " certs\n"
              << "  CRL (empty)    : " << (chain.inter_crl_empty_pem.empty() ? "MISSING" : "OK") << "\n"
              << "  CRL (revoked)  : " << (chain.inter_crl_revoked_pem.empty() ? "MISSING" : "OK") << "\n";
}

int main() {
    std::cout << "╔══════════════════════════════════════════════════════════╗\n"
              << "║   cpp-payment-simulator  –  Phase 2: mTLS Payment Demo  ║\n"
              << "╚══════════════════════════════════════════════════════════╝\n\n";

    // ── STEP 1: PKI 체인 생성 ─────────────────────────────────────────────────
    std::cout << "━━━ STEP 1: 3계층 PKI 체인 생성 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n";
    std::cout << "  RSA 2048-bit 키 5개 생성 중 (수 초 소요)..." << std::flush;

    auto t0 = std::chrono::steady_clock::now();
    auto chain = pki::PkiFactory::build_test_chain();
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();

    std::cout << " 완료 (" << elapsed << "ms)\n";
    print_cert_chain_info(chain);

    // ── STEP 2: VAN 서버 시작 ─────────────────────────────────────────────────
    std::cout << "\n━━━ STEP 2: VAN 서버 시작 (mTLS, CRL 체크 활성화) ━━━━━━━━━━━\n";

    auto server_ctx = pki::TlsContext::make_server(
        chain.van_chain_pem,
        chain.van_key_pem,
        chain.ca_bundle_pem,
        chain.inter_crl_empty_pem   // 빈 CRL (정상 단말기 허용)
    );

    network::VanServer server(std::move(server_ctx), 0);  // port=0 → OS 자동 할당
    server.start();
    server.wait_ready(3000);

    std::cout << "  VAN 서버 수신 포트: " << server.port() << "\n";
    std::cout << "  TLS 최소 버전    : TLS 1.2\n";
    std::cout << "  클라이언트 인증  : 강제 요구 (mTLS)\n";
    std::cout << "  CRL 체크         : 활성화\n\n";

    // ── STEP 3: 단말기 연결 + 승인 요청 ──────────────────────────────────────
    std::cout << "━━━ STEP 3: 단말기 연결 + 승인 요청 (0200) ━━━━━━━━━━━━━━━━━━\n";

    network::TerminalClient terminal(
        pki::TlsContext::make_client(
            chain.terminal_chain_pem,
            chain.terminal_key_pem,
            chain.ca_bundle_pem
        )
    );

    bool ok = terminal.connect("127.0.0.1", server.port());
    std::cout << "  TLS 핸드셰이크   : " << (ok ? "✔ 성공" : "✘ 실패") << "\n";
    if (!ok) {
        std::cout << "  오류: " << terminal.last_error() << "\n";
        return 1;
    }
    std::cout << "  서버 인증서 CN   : " << terminal.peer_cn() << "\n";
    std::cout << "  클라이언트 인증서: 단말기 (mTLS 검증 완료)\n\n";

    // 승인 요청 전송
    iso8583::Message auth_req(iso8583::mti::AUTH_REQ);
    auth_req.set_pan("4111111111111111");
    auth_req.set_field(3,  "000000");
    auth_req.set_field(4,  "000000050000");   // 500 KRW
    auth_req.set_field(7,  "0415120000");
    auth_req.set_field(11, "000001");
    auth_req.set_field(12, "120000");
    auth_req.set_field(13, "0415");
    auth_req.set_field(37, "RETREF000001");
    auth_req.set_field(41, "TID00001");
    auth_req.set_field(49, "410");

    std::cout << "[단말기→VAN] 승인 요청 전송:\n"
              << auth_req.dump() << "\n\n";

    auto resp_bytes = terminal.send_recv(auth_req.serialize());

    iso8583::Message auth_resp;
    auth_resp.deserialize(resp_bytes.data(), static_cast<int>(resp_bytes.size()));

    std::cout << "[VAN→단말기] 승인 응답 수신:\n"
              << auth_resp.dump() << "\n\n";

    auto rc = auth_resp.get_field(39).value_or("??");
    auto approval = auth_resp.get_field(38).value_or("??????");
    std::cout << (rc == "00" ? "  ✔ 승인 완료 – 승인번호: " : "  ✘ 거절 – 응답코드: ")
              << (rc == "00" ? approval : rc) << "\n\n";

    // ── STEP 4: 취소 요청 ─────────────────────────────────────────────────────
    std::cout << "━━━ STEP 4: 취소 요청 (0420) ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n";

    iso8583::Message rev_req(iso8583::mti::REVERSAL_REQ);
    rev_req.set_pan("4111111111111111");
    rev_req.set_field(3,  "000000");
    rev_req.set_field(4,  "000000050000");
    rev_req.set_field(11, "000002");
    rev_req.set_field(37, "RETREF000002");
    rev_req.set_field(41, "TID00001");
    rev_req.set_field(49, "410");

    auto rev_resp_bytes = terminal.send_recv(rev_req.serialize());
    iso8583::Message rev_resp;
    rev_resp.deserialize(rev_resp_bytes.data(), static_cast<int>(rev_resp_bytes.size()));

    auto rev_rc = rev_resp.get_field(39).value_or("??");
    std::cout << "  응답 MTI: " << rev_resp.mti() << "\n";
    std::cout << (rev_rc == "00" ? "  ✔ 취소 완료\n\n" : "  ✘ 취소 실패 – 코드: " + rev_rc + "\n\n");

    terminal.disconnect();

    // ── STEP 5: 폐기 인증서 거부 테스트 ──────────────────────────────────────
    std::cout << "━━━ STEP 5: 폐기된 인증서 접속 시도 (거부 예상) ━━━━━━━━━━━━━\n";

    // 서버의 CRL을 폐기 목록으로 교체
    server.stop();
    auto server_ctx2 = pki::TlsContext::make_server(
        chain.van_chain_pem,
        chain.van_key_pem,
        chain.ca_bundle_pem,
        chain.inter_crl_revoked_pem  // ← 폐기 CRL (serial 999 포함)
    );
    network::VanServer server2(std::move(server_ctx2), 0);
    server2.start();
    server2.wait_ready(3000);

    std::cout << "  새 서버 포트: " << server2.port() << " (폐기 CRL 활성화)\n";

    // 폐기된 단말기 인증서로 접속 시도
    network::TerminalClient revoked_terminal(
        pki::TlsContext::make_client(
            chain.terminal_revoked_chain_pem,
            chain.terminal_revoked_key_pem,
            chain.ca_bundle_pem
        )
    );

    bool revoked_ok = revoked_terminal.connect("127.0.0.1", server2.port());
    std::cout << "  폐기 인증서 접속 결과: "
              << (revoked_ok ? "✘ 잘못됨! 접속 허용됨" : "✔ 정상 거부") << "\n";
    if (!revoked_ok) {
        std::cout << "  거부 사유: " << revoked_terminal.last_error() << "\n";
    }

    server2.stop();

    std::cout << "\n══════════════════════════════════════════════════════════\n"
              << "  mTLS 결제 시뮬레이션 완료\n"
              << "  PKI 체인: Root CA → Intermediate CA → 단말기/VAN 인증서\n"
              << "  CRL 체크: 폐기 인증서 접속 거부 확인\n"
              << "══════════════════════════════════════════════════════════\n";
    return 0;
}
