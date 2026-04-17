#pragma once

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace payment::emv {

// ─── 에러 타입 ────────────────────────────────────────────────────────────────

class TlvError : public std::runtime_error {
public:
    explicit TlvError(const std::string& msg) : std::runtime_error(msg) {}
};

// ─── 태그 타입 및 유틸리티 ────────────────────────────────────────────────────

using TagId = uint32_t;

/// 태그 인코딩에 필요한 바이트 수 반환 (1 or 2)
int tag_byte_count(TagId tag) noexcept;

/// 태그가 constructed (복합) 타입인지 여부 (첫 번째 바이트 bit5)
bool tag_is_constructed(TagId tag) noexcept;

// ─── EMV 주요 태그 상수 ───────────────────────────────────────────────────────

namespace tags {

// 거래 인증 관련
constexpr TagId AC           = 0x9F26;  // Application Cryptogram (ARQC/TC)
constexpr TagId CID          = 0x9F27;  // Cryptogram Information Data
constexpr TagId ATC          = 0x9F36;  // Application Transaction Counter
constexpr TagId UN           = 0x9F37;  // Unpredictable Number
constexpr TagId IAD          = 0x9F10;  // Issuer Application Data

// 단말기 / 카드 공통
constexpr TagId AIP          = 0x82;    // Application Interchange Profile
constexpr TagId TVR          = 0x95;    // Terminal Verification Results
constexpr TagId TXN_DATE     = 0x9A;    // Transaction Date
constexpr TagId TXN_TYPE     = 0x9C;    // Transaction Type
constexpr TagId AMOUNT_AUTH  = 0x9F02;  // Amount, Authorised
constexpr TagId AMOUNT_OTHER = 0x9F03;  // Amount, Other
constexpr TagId CURRENCY_CODE    = 0x5F2A; // Transaction Currency Code
constexpr TagId TERMINAL_COUNTRY = 0x9F1A; // Terminal Country Code

// 카드 번호 관련
constexpr TagId TRACK2_EQUIV = 0x57;    // Track 2 Equivalent Data
constexpr TagId PAN          = 0x5A;    // Application Primary Account Number

// 응답 관련
constexpr TagId ISSUER_AUTH  = 0x91;    // Issuer Authentication Data (ARPC + ARC)
constexpr TagId AUTH_RESP_CODE = 0x8A;  // Authorisation Response Code

// FCI / Application Selection
constexpr TagId FCI_TEMPLATE = 0x6F;    // File Control Information Template
constexpr TagId FCI_PROP     = 0xA5;    // FCI Proprietary Template
constexpr TagId APP_TEMPLATE = 0x61;    // Application Template
constexpr TagId APP_IDENTIFIER = 0x4F;  // Application Identifier (AID)
constexpr TagId APP_LABEL    = 0x50;    // Application Label
constexpr TagId APP_PRIORITY = 0x87;    // Application Priority Indicator

// Script
constexpr TagId ISSUER_SCRIPT_71 = 0x71; // Issuer Script Template 1
constexpr TagId ISSUER_SCRIPT_72 = 0x72; // Issuer Script Template 2

} // namespace tags

// ─── CID 비트 정의 ────────────────────────────────────────────────────────────

namespace cid {
constexpr uint8_t ARQC = 0x80;  // bits7-6: 10 = ARQC
constexpr uint8_t TC   = 0x40;  // bits7-6: 01 = TC (Transaction Certificate)
constexpr uint8_t AAC  = 0x00;  // bits7-6: 00 = AAC (Application Authentication Cryptogram)
} // namespace cid

// ─── TlvNode ─────────────────────────────────────────────────────────────────

struct TlvNode {
    TagId                tag;
    std::vector<uint8_t> value;     // primitive: 실제 값, constructed: 인코딩 전 원본 bytes
    std::vector<TlvNode> children;  // constructed 타입일 때 파싱된 자식 노드

    bool is_constructed() const noexcept { return tag_is_constructed(tag); }

    /// 자식 또는 자신 중 target 태그를 가진 첫 번째 노드 반환 (DFS)
    const TlvNode* find(TagId target) const noexcept;

    /// value를 16진수 문자열로 변환
    std::string value_hex() const;
};

/// nodes 리스트에서 target 태그를 가진 첫 번째 노드 반환
const TlvNode* find_tlv(const std::vector<TlvNode>& nodes, TagId target) noexcept;

// ─── TlvParser ───────────────────────────────────────────────────────────────

class TlvParser {
public:
    /// BER-TLV 바이트 스트림을 파싱하여 TlvNode 목록 반환
    /// constructed 태그는 자동으로 재귀 파싱됨
    static std::vector<TlvNode> parse(const uint8_t* data, size_t len);
    static std::vector<TlvNode> parse(const std::vector<uint8_t>& data);
};

// ─── TlvBuilder ──────────────────────────────────────────────────────────────

class TlvBuilder {
public:
    TlvBuilder& add(TagId tag, std::vector<uint8_t> value);
    TlvBuilder& add(TagId tag, uint8_t value);
    TlvBuilder& add(TagId tag, uint16_t value);  // big-endian 2바이트
    TlvBuilder& add_constructed(TagId tag, const std::vector<TlvNode>& children);

    std::vector<uint8_t> build() const;

    /// TlvNode 목록을 BER-TLV로 직렬화
    static std::vector<uint8_t> pack(const std::vector<TlvNode>& nodes);

    /// 단일 TlvNode를 BER-TLV로 직렬화
    static std::vector<uint8_t> pack_one(const TlvNode& node);

private:
    std::vector<TlvNode> nodes_;
};

// ─── AID 선택 ─────────────────────────────────────────────────────────────────

struct AppInfo {
    std::vector<uint8_t> aid;
    std::string          label;
    uint8_t              priority;  // 낮을수록 우선 (0 = 없음)
};

class AidSelector {
public:
    /// 지원 AID 추가 (partial match 허용: AID가 supported prefix로 시작하면 매칭)
    void add_supported(std::vector<uint8_t> aid);

    /// card_apps 중 supported 목록과 매칭되는 것을 priority 순으로 선택
    std::optional<AppInfo> select(const std::vector<AppInfo>& card_apps) const;

    /// 공통 테스트용 AID
    static std::vector<uint8_t> visa_credit_aid();      // A0 00 00 00 03 10 10
    static std::vector<uint8_t> mastercard_aid();       // A0 00 00 00 04 10 10

private:
    std::vector<std::vector<uint8_t>> supported_;
};

} // namespace payment::emv
