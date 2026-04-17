/**
 * @file payment_flow.cpp
 * @brief 결제 흐름 시뮬레이션 예제
 *
 * 시뮬레이션 흐름:
 *   1. 단말기 → VAN사  : 승인 요청 (0200) 빌드 & 직렬화
 *   2. VAN사  → 단말기 : 승인 응답 (0210) 파싱
 *   3. 단말기 → VAN사  : 취소 요청 (0420) 빌드 & 직렬화
 */

#include "iso8583/message.hpp"
#include "iso8583/types.hpp"

#include <chrono>
#include <iomanip>
#include <iostream>
#include <sstream>

using namespace payment::iso8583;

// ─── 현재 시각 포맷 유틸 ──────────────────────────────────────────────────────
static std::string now_mmddhhmm() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm* tm = std::localtime(&t);
    std::ostringstream oss;
    oss << std::setw(2) << std::setfill('0') << (tm->tm_mon + 1)
        << std::setw(2) << std::setfill('0') << tm->tm_mday
        << std::setw(2) << std::setfill('0') << tm->tm_hour
        << std::setw(2) << std::setfill('0') << tm->tm_min
        << std::setw(2) << std::setfill('0') << tm->tm_sec;
    return oss.str();
}

// ─── VAN 서버 시뮬레이터 ──────────────────────────────────────────────────────
// 실제 환경에서는 소켓으로 송수신하지만, 여기서는 메모리 버퍼로 시뮬레이션
static std::vector<uint8_t> van_server_process(const std::vector<uint8_t>& request_bytes) {
    // 1) 요청 파싱
    Message req;
    req.deserialize(request_bytes.data(), static_cast<int>(request_bytes.size()));

    std::cout << "\n[VAN Server] Received:\n" << req.dump() << "\n\n";

    // 2) 응답 메시지 구성
    //    MTI: 0200 → 0210 (승인), 0420 → 0430 (취소)
    std::string resp_mti = req.mti();
    resp_mti[2] = '1'; // x2x0 → x2x0+10 = x2x0에서 세번째 자리 0→1

    Message resp(resp_mti);

    // 요청 필드 중 응답에 그대로 에코할 필드들
    for (int f : {2, 3, 4, 7, 11, 12, 13, 37, 41, 49}) {
        auto v = req.get_field(f);
        if (v) {
            if (f == 2) resp.set_pan(v.value());
            else        resp.set_field(f, v.value());
        }
    }

    // 승인 코드 & 응답 코드 추가
    resp.set_field(38, "APPR01");   // Authorization code
    resp.set_field(39, "00");        // "00" = Approved

    return resp.serialize();
}

// ─── 메인 ─────────────────────────────────────────────────────────────────────
int main() {
    std::cout << "╔══════════════════════════════════════════════════════╗\n"
              << "║       cpp-payment-simulator  –  Payment Flow Demo   ║\n"
              << "╚══════════════════════════════════════════════════════╝\n\n";

    // ── STEP 1: 승인 요청 (0200) 빌드 ──────────────────────────────────────────
    std::cout << "━━━ STEP 1: 승인 요청 (0200) 빌드 ━━━━━━━━━━━━━━━━━━━━━━━━━\n";

    Message auth_req(mti::AUTH_REQ);
    auth_req.set_pan("4111111111111111");       // Visa Test PAN
    auth_req.set_field(3,  "000000");            // Purchase
    auth_req.set_field(4,  "000000050000");      // 500.00 KRW
    auth_req.set_field(7,  now_mmddhhmm());      // TX DateTime
    auth_req.set_field(11, "000001");            // STAN
    auth_req.set_field(12, now_mmddhhmm().substr(4)); // Local Time
    auth_req.set_field(13, now_mmddhhmm().substr(0, 4)); // Local Date
    auth_req.set_field(14, "2612");              // Expiry: 2026/12
    auth_req.set_field(22, "051");               // POS Entry: Chip
    auth_req.set_field(37, "RRN00000001 ");      // RRN (12자)
    auth_req.set_field(41, "TID00001");          // Terminal ID (8자)
    auth_req.set_field(42, "MID000000000001");   // Merchant ID (15자)
    auth_req.set_field(49, "410");               // KRW

    // EMV TLV 데이터 (Field 55) – 더미 데이터
    std::string emv_data;
    emv_data += "\x9F\x02\x06\x00\x00\x00\x05\x00\x00"; // Amount Auth: 500
    emv_data += "\x9F\x03\x06\x00\x00\x00\x00\x00\x00"; // Amount Other
    emv_data += "\x9F\x27\x01\x80";                      // Cryptogram Info: TC
    emv_data += "\x9F\x26\x08\xDE\xAD\xBE\xEF\x01\x23\x45\x67"; // Cryptogram
    auth_req.set_field(55, emv_data);

    std::cout << "[Terminal] Built auth request:\n" << auth_req.dump() << "\n\n";

    // 직렬화
    auto req_bytes = auth_req.serialize();
    std::cout << "[Terminal] Serialized " << req_bytes.size() << " bytes: ";
    for (std::size_t i = 0; i < std::min(req_bytes.size(), std::size_t(32)); ++i) {
        std::cout << std::hex << std::uppercase << std::setw(2) << std::setfill('0')
                  << static_cast<int>(req_bytes[i]);
    }
    if (req_bytes.size() > 32) std::cout << "...";
    std::cout << std::dec << "\n\n";

    // ── STEP 2: VAN 서버 처리 & 응답 수신 ─────────────────────────────────────
    std::cout << "━━━ STEP 2: VAN 서버 처리 & 응답 수신 ━━━━━━━━━━━━━━━━━━━━━━\n";

    auto resp_bytes = van_server_process(req_bytes);

    Message auth_resp;
    auth_resp.deserialize(resp_bytes.data(), static_cast<int>(resp_bytes.size()));

    std::cout << "[Terminal] Received auth response:\n" << auth_resp.dump() << "\n\n";

    auto rc = auth_resp.get_field(39).value_or("??");
    auto approval = auth_resp.get_field(38).value_or("??????");
    if (rc == "00") {
        std::cout << "✔ 승인 완료 – 승인번호: " << approval << "\n\n";
    } else {
        std::cout << "✘ 승인 거부 – 응답코드: " << rc << "\n\n";
    }

    // ── STEP 3: 취소 요청 (0420) 빌드 ──────────────────────────────────────────
    std::cout << "━━━ STEP 3: 취소 요청 (0420) 빌드 ━━━━━━━━━━━━━━━━━━━━━━━━━\n";

    Message reversal(mti::REVERSAL_REQ);
    reversal.set_pan("4111111111111111");
    reversal.set_field(3,  "000000");
    reversal.set_field(4,  "000000050000");
    reversal.set_field(7,  now_mmddhhmm());
    reversal.set_field(11, "000002");             // 취소 STAN
    reversal.set_field(37, "RRN00000002 ");
    reversal.set_field(41, "TID00001");
    reversal.set_field(49, "410");
    // Field 56: 원본 거래 데이터 (Original MTI + STAN + DateTime + RRN)
    reversal.set_field(56, "020000000100000415RRN00000001 ");

    std::cout << "[Terminal] Built reversal:\n" << reversal.dump() << "\n\n";

    auto rev_bytes = reversal.serialize();
    std::cout << "[Terminal] Reversal serialized: " << rev_bytes.size() << " bytes\n\n";

    // ── STEP 4: 취소 응답 처리 ────────────────────────────────────────────────
    std::cout << "━━━ STEP 4: 취소 응답 처리 ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n";
    auto rev_resp_bytes = van_server_process(rev_bytes);

    Message rev_resp;
    rev_resp.deserialize(rev_resp_bytes.data(), static_cast<int>(rev_resp_bytes.size()));
    std::cout << "[Terminal] Reversal response:\n" << rev_resp.dump() << "\n\n";

    auto rev_rc = rev_resp.get_field(39).value_or("??");
    if (rev_rc == "00") {
        std::cout << "✔ 취소 완료\n";
    } else {
        std::cout << "✘ 취소 실패 – 응답코드: " << rev_rc << "\n";
    }

    std::cout << "\n──────────────────────────────────────────────────────\n"
              << "  PAN 마스킹 예시:\n"
              << "  원본: 4111111111111111\n"
              << "  마스: " << mask_pan("4111111111111111") << "\n"
              << "──────────────────────────────────────────────────────\n";

    return 0;
}
