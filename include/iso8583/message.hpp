#pragma once

#include "bitmap.hpp"
#include "field_defs.hpp"
#include "types.hpp"

#include <map>
#include <optional>
#include <string>
#include <vector>

/**
 * @file message.hpp
 * @brief ISO 8583 메시지 빌더 / 파서
 *
 * 사용 예시 (승인 요청 0200 빌드):
 * @code
 *   Message req(mti::AUTH_REQ);
 *   req.set_pan("4111111111111111");   // Field 2 – PAN 자동 보안처리
 *   req.set_field(3,  "000000");       // Field 3 – Processing Code
 *   req.set_field(4,  "000000010000"); // Field 4 – Amount (100.00 KRW)
 *   req.set_field(11, "000001");       // Field 11 – STAN
 *   req.set_field(49, "410");          // Field 49 – KRW
 *   auto bytes = req.serialize();
 * @endcode
 *
 * 직렬화 포맷 (ASCII 모드):
 *   [MTI 4 bytes] [Bitmap 8 or 16 bytes] [Field values ...]
 */

namespace payment::iso8583 {

class Message {
public:
    // ─── 생성/소멸 ─────────────────────────────────────────────────────────────
    explicit Message(std::string mti = mti::AUTH_REQ);
    ~Message();

    // 복사 금지 (PAN 등 민감 데이터 복사 방지), 이동 허용
    Message(const Message&)            = delete;
    Message& operator=(const Message&) = delete;
    Message(Message&&)                 = default;
    Message& operator=(Message&&)      = default;

    // ─── MTI ───────────────────────────────────────────────────────────────────
    const std::string& mti() const noexcept { return mti_; }
    void set_mti(std::string mti) { mti_ = std::move(mti); }

    // ─── 필드 조작 ─────────────────────────────────────────────────────────────
    /// 일반 필드 설정 (자동 유효성 검사 포함)
    void set_field(int field_num, std::string value);

    /// 필드 값 조회. 없으면 std::nullopt 반환.
    std::optional<std::string> get_field(int field_num) const;

    /// 필드 존재 여부
    bool has_field(int field_num) const noexcept;

    /// 필드 삭제
    void remove_field(int field_num);

    // ─── PAN 전용 메서드 (Field 2) ─────────────────────────────────────────────
    /**
     * PAN 설정.
     * 내부 저장 시 마스킹 없이 저장하나, 출력/로그 시 항상 마스킹 적용.
     * 소멸자에서 메모리 안전 제로화 보장.
     */
    void set_pan(const std::string& pan);

    /**
     * 마스킹된 PAN 반환.
     * 예: "4111111111111111" → "411111******1111"
     *     앞 6자리(BIN) + '*' 중간 + 뒤 4자리 유지
     */
    std::string get_masked_pan() const;

    // ─── 직렬화 ────────────────────────────────────────────────────────────────
    /**
     * 메시지를 바이트 벡터로 직렬화.
     * 포맷: MTI(4) + Bitmap(8 or 16) + Fields
     * @throws BuildError 필드 값이 정의와 맞지 않을 때
     */
    std::vector<uint8_t> serialize() const;

    /**
     * 바이트 버퍼에서 메시지 파싱.
     * @return 소비한 바이트 수
     * @throws ParseError 파싱 실패 시
     */
    int deserialize(const uint8_t* buf, int len);

    // ─── 유틸리티 ──────────────────────────────────────────────────────────────
    /// PAN 마스킹 적용 상태로 사람이 읽을 수 있는 덤프 문자열 반환
    std::string dump() const;

    /// 세트된 모든 필드 번호 목록
    std::vector<int> field_numbers() const;

    /// 메시지 전체 길이 (직렬화 시 바이트 수 예측)
    int estimated_size() const;

private:
    std::string              mti_;
    std::map<int, std::string> fields_; ///< field_num → raw value

    /// PAN 메모리를 안전하게 제로화 (volatile + memset 조합)
    void secure_wipe_pan() noexcept;

    /// 필드 직렬화 헬퍼
    void encode_field(int field_num, const std::string& value,
                      std::vector<uint8_t>& out) const;

    /// 필드 역직렬화 헬퍼
    /// @return 소비한 바이트 수
    int decode_field(int field_num, const uint8_t* buf, int buf_len,
                     std::string& out) const;
};

// ─── 독립 유틸리티 함수 ───────────────────────────────────────────────────────

/**
 * PAN 마스킹 (앞 6자리 BIN + 뒤 4자리 보존, 나머지 '*' 처리)
 * 길이가 10 이하면 전체 마스킹.
 */
std::string mask_pan(const std::string& pan);

/**
 * 민감 문자열 메모리 제로화 (최적화 방지 보장)
 * free() 직전 호출 권장.
 */
void secure_zero_string(std::string& s) noexcept;

} // namespace payment::iso8583
