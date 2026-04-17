#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>

/**
 * @file types.hpp
 * @brief ISO 8583 기본 타입 정의
 *
 * ISO 8583은 금융 거래 전문(電文) 국제 표준으로,
 * 결제 단말기 ↔ VAN사 ↔ 카드사 간 데이터 교환에 사용됩니다.
 *
 * 구조: [MTI 4B] [Primary Bitmap 8B] [Secondary Bitmap 8B?] [Fields...]
 */

namespace payment::iso8583 {

// ─── 필드 데이터 타입 ─────────────────────────────────────────────────────────
enum class FieldType : uint8_t {
    N,    ///< Numeric           – 숫자만 (0-9), 우측 정렬, 좌측 '0' 패딩
    A,    ///< Alphabetic        – 알파벳만
    AN,   ///< Alphanumeric      – 영숫자
    ANS,  ///< AlphaNumericSpec  – 영숫자 + 특수문자
    B,    ///< Binary            – 바이너리 raw bytes
    Z,    ///< Track2            – 트랙2 코드 셋 (숫자 + 구분자)
    XN,   ///< Amount            – 'C'/'D' prefix + 숫자 (크레딧/데빗)
};

// ─── 필드 길이 표현 방식 ──────────────────────────────────────────────────────
enum class LengthIndicator : uint8_t {
    FIXED,    ///< 고정 길이: max_len 바이트 고정
    LLVAR,    ///< 가변 길이: 2자리 ASCII 길이 prefix + 값 (LL = 최대 99)
    LLLVAR,   ///< 가변 길이: 3자리 ASCII 길이 prefix + 값 (LLL = 최대 999)
};

// ─── 필드 정의 메타데이터 ─────────────────────────────────────────────────────
struct FieldDef {
    int              num;        ///< 필드 번호 (1-128)
    const char*      name;       ///< 필드 이름
    FieldType        type;       ///< 데이터 타입
    LengthIndicator  length_ind; ///< 길이 표현 방식
    int              max_len;    ///< 최대 길이 (바이트/문자 수)
};

// ─── MTI 메시지 타입 상수 ─────────────────────────────────────────────────────
namespace mti {
    constexpr const char* AUTH_REQ       = "0200"; ///< 승인 요청
    constexpr const char* AUTH_RESP      = "0210"; ///< 승인 응답
    constexpr const char* REVERSAL_REQ   = "0420"; ///< 취소 요청
    constexpr const char* REVERSAL_RESP  = "0430"; ///< 취소 응답
    constexpr const char* NETWORK_REQ    = "0800"; ///< 네트워크 관리 요청 (Sign-On)
    constexpr const char* NETWORK_RESP   = "0810"; ///< 네트워크 관리 응답
}

// ─── 예외 타입 ────────────────────────────────────────────────────────────────
class ParseError : public std::runtime_error {
public:
    explicit ParseError(const std::string& msg)
        : std::runtime_error("[ISO8583 Parse] " + msg) {}
};

class BuildError : public std::runtime_error {
public:
    explicit BuildError(const std::string& msg)
        : std::runtime_error("[ISO8583 Build] " + msg) {}
};

} // namespace payment::iso8583
