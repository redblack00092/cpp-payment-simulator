/**
 * @file full_payment_flow.cpp
 * @brief Phase 1~4 통합 데모: 실제 단말기 ↔ VAN사 구간 재현
 *
 * 시뮬레이션 흐름:
 *   1. PKI 체인 생성 (Root CA → Intermediate CA → 단말기/VAN 인증서)
 *   2. EMV 카드 탭 시뮬레이션 (AID 선택 → ARQC 생성 → Field 55 패킹)
 *   3. ISO 8583 0200 빌드 → mTLS로 VAN 전송
 *   4. VAN: TLV 파싱 → ARQC 검증 → ARPC 생성 → 0210 응답 (Field 55)
 *   5. 단말기: 0210 파싱 → Tag 91 추출 → ARPC 검증 → 승인 완료
 *   6. 취소 시나리오: 0420 → 0430
 */

#include "emv/crypto.hpp"
#include "emv/tlv.hpp"
#include "iso8583/message.hpp"
#include "network/terminal_client.hpp"
#include "network/van_server.hpp"
#include "os_abstraction/thread.hpp"
#include "os_abstraction/timer.hpp"
#include "pki/tls_context.hpp"
#include "pki/x509_builder.hpp"

#include <cstdio>
#include <iostream>
#include <string>

using namespace payment;
using namespace payment::emv;

// ─── 출력 유틸 ───────────────────────────────────────────────────────────────

static std::string to_hex(const uint8_t* data, size_t len) {
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        char buf[3];
        snprintf(buf, sizeof(buf), "%02X", data[i]);
        out += buf;
    }
    return out;
}

static std::string bytes_to_hex(const std::vector<uint8_t>& v) {
    return to_hex(v.data(), v.size());
}

// hex string → bytes
static std::vector<uint8_t> hex_to_bytes(const std::string& hex) {
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i + 1 < hex.size(); i += 2)
        out.push_back(static_cast<uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16)));
    return out;
}

// ─── EMV 인식 VAN 핸들러 ─────────────────────────────────────────────────────

static std::vector<uint8_t> emv_van_handler(const std::vector<uint8_t>& req_bytes) {
    iso8583::Message req;
    req.deserialize(req_bytes.data(), static_cast<int>(req_bytes.size()));

    const std::string mti = req.mti();
    std::cout << "  [VAN] MTI " << mti << " 수신\n";

    // 응답 MTI 계산 (x_0 → x_1, x_2 자리)
    std::string resp_mti = mti;
    if (resp_mti.size() == 4 && resp_mti[3] == '0')
        resp_mti[2] = static_cast<char>(resp_mti[2] + 1);

    iso8583::Message resp(resp_mti);

    // 공통 필드 에코
    for (int f : {3, 4, 7, 11, 12, 13, 37, 41, 49}) {
        auto v = req.get_field(f);
        if (v) resp.set_field(f, *v);
    }
    auto pan = req.get_field(2);
    if (pan) resp.set_pan(*pan);

    // Field 55 처리 (0200/0420)
    auto f55_hex = req.get_field(55);
    if (f55_hex && !f55_hex->empty()) {
        auto f55 = hex_to_bytes(*f55_hex);
        EmvCrypto::ArqcBytes arqc{};
        auto td = EmvCrypto::parse_field55(f55, &arqc);

        auto icc_key = EmvCrypto::test_icc_key();
        if (EmvCrypto::verify_arqc(icc_key, td, arqc)) {
            std::cout << "  [VAN] ARQC 검증 성공 – 승인\n";
            uint16_t arc = 0x3030;  // ASCII "00" approved
            auto arpc    = EmvCrypto::generate_arpc(icc_key, arqc, arc);
            auto resp_f55 = EmvCrypto::build_field55_response(arpc, arc);
            resp.set_field(55, bytes_to_hex(resp_f55));
            resp.set_field(38, "APPR01");
            resp.set_field(39, "00");
        } else {
            std::cout << "  [VAN] ARQC 검증 실패 – 거절\n";
            resp.set_field(39, "05");
        }
    } else {
        // Field 55 없는 취소 등 일반 거래
        resp.set_field(38, "APPR01");
        resp.set_field(39, "00");
    }

    return resp.serialize();
}

// ─── 메인 ────────────────────────────────────────────────────────────────────

int main() {
    std::cout << "╔══════════════════════════════════════════════════════════╗\n"
              << "║  cpp-payment-simulator  –  Full Payment Flow Demo       ║\n"
              << "║  Phase 1 (ISO 8583) + Phase 2 (mTLS) +                  ║\n"
              << "║  Phase 3 (EMV TLV/Crypto) + Phase 4 (OS Abstraction)    ║\n"
              << "╚══════════════════════════════════════════════════════════╝\n\n";

    // ━━━ STEP 0: OS 추상화 레이어 준비 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    std::cout << "━━━ STEP 0: OS 추상화 레이어 (IThread / ITimer) ━━━━━━━━━━━━━━\n";

    auto stopwatch = os::Stopwatch();  // 전체 처리 시간 측정

    // IThread: PKI 체인 생성을 백그라운드 스레드로 시뮬레이션
    auto bg_thread = os::make_thread();
    auto sem       = os::make_semaphore(0);
    pki::PkiChain chain;

    bg_thread->start("pki-init", 0, [&chain, &sem] {
        chain = pki::PkiFactory::build_test_chain();
        sem->give();  // ISemaphore: 완료 신호
    });

    // ITimer: 진행 상황 출력 타이머
    auto progress_timer = os::make_timer();
    std::atomic<int> dots{0};
    progress_timer->start_periodic(200, [&dots] {
        std::cout << "." << std::flush;
        dots.fetch_add(1);
    });

    std::cout << "  PKI 체인 생성 중 (RSA 2048-bit × 5)";
    sem->take(-1);  // 완료까지 대기
    progress_timer->stop();
    std::cout << " 완료 (" << stopwatch.elapsed_ms() << "ms)\n";

    bg_thread->join();
    std::cout << "  Root CA → Intermediate CA → 단말기/VAN 인증서 생성 완료\n\n";

    // ━━━ STEP 1: EMV 카드 탭 시뮬레이션 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    std::cout << "━━━ STEP 1: EMV 카드 탭 + AID 선택 ━━━━━━━━━━━━━━━━━━━━━━━━━━\n";

    // AID 선택 (단말기 지원 AID 목록 vs 카드 제공 AID)
    AidSelector selector;
    selector.add_supported(AidSelector::visa_credit_aid());
    selector.add_supported(AidSelector::mastercard_aid());

    std::vector<AppInfo> card_apps = {
        {AidSelector::mastercard_aid(), "Mastercard Credit", 2},
        {AidSelector::visa_credit_aid(), "Visa Credit", 1},
    };

    auto selected = selector.select(card_apps);
    std::cout << "  카드 AID 목록 : Mastercard(priority=2), Visa(priority=1)\n"
              << "  선택된 AID   : " << selected->label
              << " [" << bytes_to_hex(selected->aid) << "]\n\n";

    // ━━━ STEP 2: ARQC 생성 (카드 크립토그램) ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    std::cout << "━━━ STEP 2: ARQC 생성 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n";

    TransactionData td;
    td.amount_auth      = {0x00, 0x00, 0x00, 0x00, 0x50, 0x00}; // 5,000원
    td.amount_other     = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    td.terminal_country = {0x04, 0x10};  // 한국(410)
    td.tvr              = {0x00, 0x00, 0x00, 0x00, 0x00};
    td.currency_code    = {0x04, 0x10};
    td.txn_date         = {0x26, 0x04, 0x17};  // 2026-04-17
    td.txn_type         = 0x00;                 // Purchase
    td.un               = {0xDE, 0xAD, 0xBE, 0xEF};
    td.aip              = {0x39, 0x00};
    td.atc              = {0x00, 0x05};
    td.iad              = {0x06, 0x01, 0x0A, 0x03, 0xA0};

    auto icc_key = EmvCrypto::test_icc_key();
    auto arqc    = EmvCrypto::generate_arqc(icc_key, td);
    auto field55 = EmvCrypto::build_field55(td, arqc);

    std::cout << "  ICC 키     : " << to_hex(icc_key.data(), icc_key.size()) << "\n"
              << "  ARQC       : " << to_hex(arqc.data(), arqc.size()) << "\n"
              << "  Field 55   : " << bytes_to_hex(field55) << "\n\n";

    // ━━━ STEP 3: mTLS VAN 서버 시작 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    std::cout << "━━━ STEP 3: mTLS VAN 서버 시작 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n";

    auto van_ctx = pki::TlsContext::make_server(
        chain.van_chain_pem, chain.van_key_pem,
        chain.ca_bundle_pem, chain.inter_crl_empty_pem);

    network::VanServer server(std::move(van_ctx), 0);
    server.set_handler(emv_van_handler);
    server.start();
    server.wait_ready(3000);
    std::cout << "  서버 포트   : " << server.port() << "\n"
              << "  TLS 버전   : TLS 1.2 (고정)\n"
              << "  인증 방식  : mTLS (클라이언트 인증서 강제)\n"
              << "  CRL 체크   : 활성화\n\n";

    // ━━━ STEP 4: 단말기 연결 + 승인 요청 (0200 + Field 55) ━━━━━━━━━━━━━━━━━━
    std::cout << "━━━ STEP 4: 승인 요청 (0200 + EMV Field 55) ━━━━━━━━━━━━━━━━━━\n";

    auto term_ctx = pki::TlsContext::make_client(
        chain.terminal_chain_pem, chain.terminal_key_pem, chain.ca_bundle_pem);

    network::TerminalClient terminal(std::move(term_ctx));
    bool connected = terminal.connect("127.0.0.1", server.port(), 5000);
    std::cout << "  TLS 핸드셰이크 : " << (connected ? "성공" : "실패") << "\n";
    if (!connected) { std::cerr << "  오류: " << terminal.last_error() << "\n"; return 1; }
    std::cout << "  서버 CN        : " << terminal.peer_cn() << "\n";

    iso8583::Message auth_req(iso8583::mti::AUTH_REQ);
    auth_req.set_pan("4111111111111111");
    auth_req.set_field(3,  "000000");
    auth_req.set_field(4,  "000000050000");  // 5,000원
    auth_req.set_field(7,  "0417120000");
    auth_req.set_field(11, "000001");
    auth_req.set_field(12, "120000");
    auth_req.set_field(13, "0417");
    auth_req.set_field(37, "RETREF000001");
    auth_req.set_field(41, "TID00001");
    auth_req.set_field(49, "410");
    auth_req.set_field(55, bytes_to_hex(field55));

    auto resp_bytes  = terminal.send_recv(auth_req.serialize(), 5000);
    iso8583::Message auth_resp;
    auth_resp.deserialize(resp_bytes.data(), static_cast<int>(resp_bytes.size()));

    auto rc       = auth_resp.get_field(39).value_or("??");
    auto approval = auth_resp.get_field(38).value_or("??????");
    std::cout << "\n  응답 MTI  : " << auth_resp.mti() << "\n"
              << "  응답 코드 : " << rc << "\n"
              << "  승인 번호 : " << approval << "\n";

    // Field 55 응답 → Tag 91 (ARPC) 파싱
    auto f55_resp_hex = auth_resp.get_field(55);
    if (f55_resp_hex && !f55_resp_hex->empty()) {
        auto resp_f55   = hex_to_bytes(*f55_resp_hex);
        auto resp_nodes = TlvParser::parse(resp_f55);
        const TlvNode* tag91 = find_tlv(resp_nodes, tags::ISSUER_AUTH);
        if (tag91 && tag91->value.size() == 10) {
            EmvCrypto::ArpcBytes arpc_rcvd{};
            std::copy(tag91->value.begin(), tag91->value.begin() + 8, arpc_rcvd.begin());
            uint16_t arc_rcvd = (static_cast<uint16_t>(tag91->value[8]) << 8) | tag91->value[9];

            bool arpc_ok = EmvCrypto::verify_arpc(icc_key, arqc, arc_rcvd, arpc_rcvd);
            std::cout << "  ARPC 검증  : " << (arpc_ok ? "성공" : "실패") << "\n"
                      << "  ARPC 값    : " << to_hex(arpc_rcvd.data(), arpc_rcvd.size()) << "\n";
        }
    }
    std::cout << "\n  " << (rc == "00" ? "✔ 승인 완료" : "✘ 승인 거절") << " – 승인번호: " << approval << "\n\n";

    // ━━━ STEP 5: 취소 요청 (0420) ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    std::cout << "━━━ STEP 5: 취소 요청 (0420) ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n";

    iso8583::Message rev_req(iso8583::mti::REVERSAL_REQ);
    rev_req.set_pan("4111111111111111");
    rev_req.set_field(3,  "000000");
    rev_req.set_field(4,  "000000050000");
    rev_req.set_field(7,  "0417120001");
    rev_req.set_field(11, "000002");
    rev_req.set_field(37, "RETREF000002");
    rev_req.set_field(41, "TID00001");
    rev_req.set_field(49, "410");

    auto rev_resp_bytes = terminal.send_recv(rev_req.serialize(), 5000);
    iso8583::Message rev_resp;
    rev_resp.deserialize(rev_resp_bytes.data(), static_cast<int>(rev_resp_bytes.size()));

    auto rev_rc = rev_resp.get_field(39).value_or("??");
    std::cout << "  응답 MTI  : " << rev_resp.mti() << "\n"
              << "  응답 코드 : " << rev_rc << "\n"
              << "  " << (rev_rc == "00" ? "✔ 취소 완료" : "✘ 취소 실패") << "\n\n";

    terminal.disconnect();
    server.stop();

    // ━━━ 완료 요약 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    std::cout << "══════════════════════════════════════════════════════════\n"
              << "  전체 처리 시간 : " << stopwatch.elapsed_ms() << "ms\n"
              << "  Phase 1  ISO 8583    : 0200/0210/0420/0430 직렬화/파싱\n"
              << "  Phase 2  mTLS        : 3계층 PKI, CRL 체크, TLS 1.2\n"
              << "  Phase 3  EMV         : AID 선택, ARQC/ARPC, Field 55 TLV\n"
              << "  Phase 4  OS 추상화   : IThread/ISemaphore/ITimer 활용\n"
              << "══════════════════════════════════════════════════════════\n";

    return 0;
}
