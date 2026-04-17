#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

/**
 * @file bitmap.hpp
 * @brief ISO 8583 비트맵 (Primary + Secondary, 최대 128 필드)
 *
 * 비트 배치 (big-endian bit ordering):
 *   byte[0] bit7 → field 1,  byte[0] bit6 → field 2, ..., byte[0] bit0 → field 8
 *   byte[1] bit7 → field 9,  ...,  byte[7] bit0 → field 64  (Primary)
 *   byte[8] bit7 → field 65, ..., byte[15] bit0 → field 128 (Secondary)
 *
 * Field 1 (Primary bit 1) 이 세트되어 있으면 Secondary Bitmap 존재.
 */

namespace payment::iso8583 {

class Bitmap {
public:
    static constexpr int TOTAL_FIELDS  = 128;
    static constexpr int BYTES_PRIMARY = 8;
    static constexpr int BYTES_TOTAL   = 16;

    Bitmap() noexcept { data_.fill(0); }

    // ─── 비트 조작 ─────────────────────────────────────────────────────────────
    /// field_num: 1-128
    void set(int field_num) noexcept;
    void clear(int field_num) noexcept;
    bool test(int field_num) const noexcept;

    /// Secondary Bitmap 필요 여부 (field 65-128 중 하나라도 세트되어 있으면 true)
    bool needs_secondary() const noexcept;

    /// Field 1은 "secondary bitmap present" 표시자 – 직접 세트/클리어 금지
    bool has_secondary() const noexcept { return test(1); }

    // ─── 직렬화 ────────────────────────────────────────────────────────────────
    /**
     * 비트맵을 바이트 버퍼에 기록.
     * Secondary가 필요하면 Field 1을 자동으로 세트하고 16바이트 기록,
     * 아니면 8바이트만 기록.
     * @return 기록한 바이트 수 (8 or 16)
     */
    int serialize(uint8_t* buf, int buf_len) const;

    /**
     * 바이트 버퍼에서 비트맵 복원.
     * byte[0] bit7이 세트되어 있으면 Secondary(8바이트) 추가 읽기.
     * @return 소비한 바이트 수 (8 or 16), 오류 시 -1
     */
    int deserialize(const uint8_t* buf, int buf_len) noexcept;

    // ─── 디버그 ────────────────────────────────────────────────────────────────
    /// 세트된 필드 번호 목록 반환 (Field 1 제외)
    std::vector<int> active_fields() const;

    /// hex 문자열로 덤프 (예: "7230000000000000 ...")
    std::string to_hex() const;

private:
    std::array<uint8_t, BYTES_TOTAL> data_; ///< [0..7]: Primary, [8..15]: Secondary

    static int  byte_index(int field_num) noexcept { return (field_num - 1) / 8; }
    static int  bit_shift (int field_num) noexcept { return 7 - ((field_num - 1) % 8); }
};

} // namespace payment::iso8583
