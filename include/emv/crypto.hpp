#pragma once

#include "emv/tlv.hpp"

#include <array>
#include <cstdint>
#include <vector>

namespace payment::emv {

// ─── 거래 데이터 구조체 ───────────────────────────────────────────────────────

/// ARQC 생성에 필요한 EMV 거래 데이터
/// 각 필드는 EMV Book 3 CDOL1 순서에 따름
struct TransactionData {
    std::array<uint8_t, 6> amount_auth    = {};  // 9F02: Amount, Authorised (6 bytes BCD)
    std::array<uint8_t, 6> amount_other   = {};  // 9F03: Amount, Other
    std::array<uint8_t, 2> terminal_country = {}; // 9F1A: Terminal Country Code
    std::array<uint8_t, 5> tvr            = {};  // 95: Terminal Verification Results
    std::array<uint8_t, 2> currency_code  = {};  // 5F2A: Transaction Currency Code
    std::array<uint8_t, 3> txn_date       = {};  // 9A: Transaction Date (YYMMDD)
    uint8_t                txn_type       = 0;   // 9C: Transaction Type
    std::array<uint8_t, 4> un             = {};  // 9F37: Unpredictable Number
    std::array<uint8_t, 2> aip            = {};  // 82: Application Interchange Profile
    std::array<uint8_t, 2> atc            = {};  // 9F36: Application Transaction Counter
    std::vector<uint8_t>   iad            = {};  // 9F10: Issuer Application Data (variable)
};

// ─── EMV 크립토그램 생성/검증 ─────────────────────────────────────────────────

class EmvCrypto {
public:
    using ArqcBytes = std::array<uint8_t, 8>;
    using ArpcBytes = std::array<uint8_t, 8>;
    using IccKey    = std::array<uint8_t, 16>;

    /// ARQC 생성 입력 바이트열 조립 (33 bytes)
    /// 9F02(6)||9F03(6)||9F1A(2)||95(5)||5F2A(2)||9A(3)||9C(1)||9F37(4)||82(2)||9F36(2)
    static std::vector<uint8_t> build_arqc_input(const TransactionData& td);

    /// ARQC 생성: HMAC-SHA256(icc_key, input)[0:8]
    static ArqcBytes generate_arqc(const IccKey& key, const TransactionData& td);

    /// ARQC 검증
    static bool verify_arqc(const IccKey& key, const TransactionData& td,
                             const ArqcBytes& arqc);

    /// ARPC 생성: HMAC-SHA256(icc_key, arqc(8)||arc(2))[0:8]
    static ArpcBytes generate_arpc(const IccKey& key, const ArqcBytes& arqc, uint16_t arc);

    /// ARPC 검증
    static bool verify_arpc(const IccKey& key, const ArqcBytes& arqc,
                             uint16_t arc, const ArpcBytes& arpc);

    /// ISO 8583 Field 55 (단말기 → VAN): EMV 데이터를 TLV로 패킹
    /// 포함 태그: 82, 95, 9A, 9C, 9F02, 9F03, 9F10, 9F1A, 9F1E(선택), 9F26, 9F27, 9F36, 9F37, 5F2A
    static std::vector<uint8_t> build_field55(const TransactionData& td,
                                               const ArqcBytes& arqc);

    /// Field 55 파싱 → TransactionData + ARQC 추출
    static TransactionData parse_field55(const std::vector<uint8_t>& field55,
                                          ArqcBytes* arqc_out = nullptr);

    /// VAN → 단말기 Field 55 응답: Tag 91 (Issuer Authentication Data) = ARPC(8) + ARC(2)
    static std::vector<uint8_t> build_field55_response(const ArpcBytes& arpc, uint16_t arc);

    /// 테스트용 고정 ICC 키 (16 bytes)
    static IccKey test_icc_key() noexcept;
};

} // namespace payment::emv
