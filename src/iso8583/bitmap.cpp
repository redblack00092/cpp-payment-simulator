#include "iso8583/bitmap.hpp"
#include "iso8583/types.hpp"

#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace payment::iso8583 {

// ─── 비트 조작 ─────────────────────────────────────────────────────────────────

void Bitmap::set(int field_num) noexcept {
    if (field_num < 1 || field_num > TOTAL_FIELDS) return;
    data_[byte_index(field_num)] |= static_cast<uint8_t>(1u << bit_shift(field_num));
}

void Bitmap::clear(int field_num) noexcept {
    if (field_num < 1 || field_num > TOTAL_FIELDS) return;
    data_[byte_index(field_num)] &= static_cast<uint8_t>(~(1u << bit_shift(field_num)));
}

bool Bitmap::test(int field_num) const noexcept {
    if (field_num < 1 || field_num > TOTAL_FIELDS) return false;
    return (data_[byte_index(field_num)] >> bit_shift(field_num)) & 1u;
}

bool Bitmap::needs_secondary() const noexcept {
    // Secondary Bitmap 영역(byte 8..15)에 세트된 비트가 있으면 필요
    for (int i = BYTES_PRIMARY; i < BYTES_TOTAL; ++i) {
        if (data_[i] != 0) return true;
    }
    return false;
}

// ─── 직렬화 ───────────────────────────────────────────────────────────────────

int Bitmap::serialize(uint8_t* buf, int buf_len) const {
    bool secondary = needs_secondary();
    int  needed    = secondary ? BYTES_TOTAL : BYTES_PRIMARY;

    if (buf_len < needed) {
        throw BuildError("Bitmap::serialize: buffer too small ("
                         + std::to_string(buf_len) + " < " + std::to_string(needed) + ")");
    }

    // Primary Bitmap 복사 (Secondary 존재 시 bit1 강제 세트)
    for (int i = 0; i < BYTES_PRIMARY; ++i) {
        buf[i] = data_[i];
    }
    if (secondary) {
        buf[0] |= 0x80u; // Field 1 = Secondary Bitmap Present
        for (int i = BYTES_PRIMARY; i < BYTES_TOTAL; ++i) {
            buf[i] = data_[i];
        }
    }
    return needed;
}

int Bitmap::deserialize(const uint8_t* buf, int buf_len) noexcept {
    if (buf_len < BYTES_PRIMARY) return -1;

    data_.fill(0);

    // Primary Bitmap 읽기
    for (int i = 0; i < BYTES_PRIMARY; ++i) {
        data_[i] = buf[i];
    }

    // bit1 (buf[0] & 0x80) 이 세트되어 있으면 Secondary Bitmap 추가 읽기
    if (buf[0] & 0x80u) {
        if (buf_len < BYTES_TOTAL) return -1;
        for (int i = BYTES_PRIMARY; i < BYTES_TOTAL; ++i) {
            data_[i] = buf[i];
        }
        return BYTES_TOTAL;
    }
    return BYTES_PRIMARY;
}

// ─── 디버그 ────────────────────────────────────────────────────────────────────

std::vector<int> Bitmap::active_fields() const {
    std::vector<int> result;
    result.reserve(32);
    int limit = needs_secondary() ? TOTAL_FIELDS : 64;
    // Field 1은 Secondary-present 마커이므로 제외
    for (int f = 2; f <= limit; ++f) {
        if (test(f)) result.push_back(f);
    }
    return result;
}

std::string Bitmap::to_hex() const {
    std::ostringstream oss;
    int limit = needs_secondary() ? BYTES_TOTAL : BYTES_PRIMARY;
    for (int i = 0; i < limit; ++i) {
        oss << std::hex << std::uppercase << std::setw(2) << std::setfill('0')
            << static_cast<int>(data_[i]);
        if (i == BYTES_PRIMARY - 1 && limit == BYTES_TOTAL) oss << '|';
    }
    return oss.str();
}

} // namespace payment::iso8583
