#include "iso8583/message.hpp"

#include <algorithm>
#include <cstring>
#include <iomanip>
#include <sstream>

namespace payment::iso8583 {

// ═══════════════════════════════════════════════════════════════════════════════
// 독립 유틸리티
// ═══════════════════════════════════════════════════════════════════════════════

std::string mask_pan(const std::string& pan) {
    // PAN이 너무 짧으면 (BIN 6자리 + 마지막 4자리 = 10자리 미만) 전체 마스킹
    if (pan.size() < 10) {
        return std::string(pan.size(), '*');
    }
    // 앞 6자리(BIN) + '*' × (len-10) + 뒤 4자리
    std::string masked;
    masked.reserve(pan.size());
    masked.append(pan, 0, 6);
    masked.append(pan.size() - 10, '*');
    masked.append(pan, pan.size() - 4, 4);
    return masked;
}

void secure_zero_string(std::string& s) noexcept {
    if (!s.empty()) {
        // volatile 포인터를 사용하면 컴파일러가 최적화로 제거하지 못함
        volatile char* p = &s[0];
        for (std::size_t i = 0; i < s.size(); ++i) {
            p[i] = '\0';
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// Message – 생성/소멸
// ═══════════════════════════════════════════════════════════════════════════════

Message::Message(std::string mti) : mti_(std::move(mti)) {}

Message::~Message() {
    secure_wipe_pan();
}

void Message::secure_wipe_pan() noexcept {
    auto it = fields_.find(2);
    if (it != fields_.end()) {
        secure_zero_string(it->second);
    }
}

// ═══════════════════════════════════════════════════════════════════════════════
// 필드 조작
// ═══════════════════════════════════════════════════════════════════════════════

void Message::set_field(int field_num, std::string value) {
    if (field_num < 2 || field_num > 128) {
        throw BuildError("Field number out of range: " + std::to_string(field_num));
    }
    // 알려진 필드는 set 시점에 길이 즉시 검증
    const FieldDef* def = find_field_def(field_num);
    if (def && static_cast<int>(value.size()) > def->max_len) {
        throw BuildError("Field " + std::to_string(field_num)
                         + " value length " + std::to_string(value.size())
                         + " exceeds max_len " + std::to_string(def->max_len));
    }
    fields_[field_num] = std::move(value);
}

std::optional<std::string> Message::get_field(int field_num) const {
    auto it = fields_.find(field_num);
    if (it == fields_.end()) return std::nullopt;
    return it->second;
}

bool Message::has_field(int field_num) const noexcept {
    return fields_.count(field_num) > 0;
}

void Message::remove_field(int field_num) {
    if (field_num == 2) {
        // PAN 삭제 전 안전 제로화
        auto it = fields_.find(2);
        if (it != fields_.end()) {
            secure_zero_string(it->second);
        }
    }
    fields_.erase(field_num);
}

// ─── PAN 전용 ──────────────────────────────────────────────────────────────────

void Message::set_pan(const std::string& pan) {
    // 기존 PAN 먼저 안전 제거
    auto it = fields_.find(2);
    if (it != fields_.end()) {
        secure_zero_string(it->second);
    }
    fields_[2] = pan;
}

std::string Message::get_masked_pan() const {
    auto it = fields_.find(2);
    if (it == fields_.end()) return "";
    return mask_pan(it->second);
}

// ─── 보조 메서드 ────────────────────────────────────────────────────────────────

std::vector<int> Message::field_numbers() const {
    std::vector<int> nums;
    nums.reserve(fields_.size());
    for (const auto& [k, v] : fields_) nums.push_back(k);
    return nums;
}

// ═══════════════════════════════════════════════════════════════════════════════
// 필드 인코딩 / 디코딩
// ═══════════════════════════════════════════════════════════════════════════════

/**
 * 필드 값을 직렬화하여 out에 추가.
 *
 * 인코딩 규칙:
 *   FIXED + N   : 우측 정렬, 좌측 '0' 패딩 (ex: "100" → "000000000100")
 *   FIXED + A/AN/ANS: 좌측 정렬, 우측 스페이스 패딩
 *   FIXED + B   : raw bytes, 부족 시 0x00 패딩
 *   LLVAR       : 2자리 ASCII 길이 + 값 (ex: "16" + "4111...")
 *   LLLVAR      : 3자리 ASCII 길이 + 값 (ex: "016" + "4111...")
 */
void Message::encode_field(int field_num, const std::string& value,
                            std::vector<uint8_t>& out) const {
    const FieldDef* def = find_field_def(field_num);
    if (!def) {
        // 정의되지 않은 필드: ANS LLLVAR로 기본 처리
        if (value.size() > 999) {
            throw BuildError("Field " + std::to_string(field_num)
                             + ": value too long (> 999)");
        }
        char prefix[4];
        std::snprintf(prefix, sizeof(prefix), "%03d",
                      static_cast<int>(value.size()));
        out.insert(out.end(), prefix, prefix + 3);
        out.insert(out.end(), value.begin(), value.end());
        return;
    }

    switch (def->length_ind) {
    case LengthIndicator::FIXED: {
        int target = def->max_len;
        if (def->type == FieldType::N || def->type == FieldType::XN) {
            // 우측 정렬, 좌측 '0' 패딩
            int pad = target - static_cast<int>(value.size());
            if (pad < 0) {
                throw BuildError("Field " + std::to_string(field_num)
                                 + " value '" + value + "' exceeds max_len "
                                 + std::to_string(target));
            }
            for (int i = 0; i < pad; ++i) out.push_back('0');
            out.insert(out.end(), value.begin(), value.end());
        } else if (def->type == FieldType::B) {
            // Binary: raw, 0x00 패딩
            int pad = target - static_cast<int>(value.size());
            if (pad < 0) {
                throw BuildError("Field " + std::to_string(field_num)
                                 + " binary value exceeds max_len "
                                 + std::to_string(target));
            }
            out.insert(out.end(), value.begin(), value.end());
            for (int i = 0; i < pad; ++i) out.push_back(0x00);
        } else {
            // A/AN/ANS: 좌측 정렬, 우측 스페이스 패딩
            int pad = target - static_cast<int>(value.size());
            if (pad < 0) {
                // 초과 시 우측 잘라내기 (truncate)
                out.insert(out.end(), value.begin(),
                           value.begin() + target);
            } else {
                out.insert(out.end(), value.begin(), value.end());
                for (int i = 0; i < pad; ++i) out.push_back(' ');
            }
        }
        break;
    }
    case LengthIndicator::LLVAR: {
        if (static_cast<int>(value.size()) > def->max_len) {
            throw BuildError("Field " + std::to_string(field_num)
                             + " LLVAR value too long: " + std::to_string(value.size())
                             + " > " + std::to_string(def->max_len));
        }
        char prefix[3];
        std::snprintf(prefix, sizeof(prefix), "%02d",
                      static_cast<int>(value.size()));
        out.insert(out.end(), prefix, prefix + 2);
        out.insert(out.end(), value.begin(), value.end());
        break;
    }
    case LengthIndicator::LLLVAR: {
        if (static_cast<int>(value.size()) > def->max_len) {
            throw BuildError("Field " + std::to_string(field_num)
                             + " LLLVAR value too long: " + std::to_string(value.size())
                             + " > " + std::to_string(def->max_len));
        }
        char prefix[4];
        std::snprintf(prefix, sizeof(prefix), "%03d",
                      static_cast<int>(value.size()));
        out.insert(out.end(), prefix, prefix + 3);
        out.insert(out.end(), value.begin(), value.end());
        break;
    }
    }
}

int Message::decode_field(int field_num, const uint8_t* buf, int buf_len,
                           std::string& out) const {
    const FieldDef* def = find_field_def(field_num);

    // 정의 없는 필드: LLLVAR 기본 처리
    if (!def) {
        if (buf_len < 3) {
            throw ParseError("Field " + std::to_string(field_num)
                             + ": buffer too short for LLLVAR prefix");
        }
        int len = (buf[0] - '0') * 100 + (buf[1] - '0') * 10 + (buf[2] - '0');
        if (len < 0 || buf_len < 3 + len) {
            throw ParseError("Field " + std::to_string(field_num)
                             + ": buffer too short for LLLVAR data (need "
                             + std::to_string(3 + len) + ")");
        }
        out.assign(reinterpret_cast<const char*>(buf + 3), len);
        return 3 + len;
    }

    switch (def->length_ind) {
    case LengthIndicator::FIXED: {
        int len = def->max_len;
        if (buf_len < len) {
            throw ParseError("Field " + std::to_string(field_num)
                             + ": buffer too short for FIXED field (need "
                             + std::to_string(len) + ", have "
                             + std::to_string(buf_len) + ")");
        }
        out.assign(reinterpret_cast<const char*>(buf), len);
        // Numeric: 앞쪽 '0' 패딩 제거 (선택적 – 원본 보존이 일반적이므로 유지)
        return len;
    }
    case LengthIndicator::LLVAR: {
        if (buf_len < 2) {
            throw ParseError("Field " + std::to_string(field_num)
                             + ": buffer too short for LLVAR prefix");
        }
        int len = (buf[0] - '0') * 10 + (buf[1] - '0');
        if (len < 0 || len > def->max_len || buf_len < 2 + len) {
            throw ParseError("Field " + std::to_string(field_num)
                             + ": invalid LLVAR length " + std::to_string(len));
        }
        out.assign(reinterpret_cast<const char*>(buf + 2), len);
        return 2 + len;
    }
    case LengthIndicator::LLLVAR: {
        if (buf_len < 3) {
            throw ParseError("Field " + std::to_string(field_num)
                             + ": buffer too short for LLLVAR prefix");
        }
        int len = (buf[0] - '0') * 100 + (buf[1] - '0') * 10 + (buf[2] - '0');
        if (len < 0 || len > def->max_len || buf_len < 3 + len) {
            throw ParseError("Field " + std::to_string(field_num)
                             + ": invalid LLLVAR length " + std::to_string(len));
        }
        out.assign(reinterpret_cast<const char*>(buf + 3), len);
        return 3 + len;
    }
    }
    return -1; // unreachable
}

// ═══════════════════════════════════════════════════════════════════════════════
// serialize
// ═══════════════════════════════════════════════════════════════════════════════

std::vector<uint8_t> Message::serialize() const {
    if (mti_.size() != 4) {
        throw BuildError("MTI must be exactly 4 characters, got: '" + mti_ + "'");
    }

    // 1) Bitmap 구성
    Bitmap bitmap;
    for (const auto& [field_num, _] : fields_) {
        bitmap.set(field_num);
    }

    // 2) 버퍼 예약 (대략적인 크기)
    std::vector<uint8_t> out;
    out.reserve(512);

    // 3) MTI 기록 (4 bytes ASCII)
    out.insert(out.end(), mti_.begin(), mti_.end());

    // 4) Bitmap 기록 (8 or 16 bytes)
    uint8_t bitmap_buf[16];
    int bitmap_len = bitmap.serialize(bitmap_buf, sizeof(bitmap_buf));
    out.insert(out.end(), bitmap_buf, bitmap_buf + bitmap_len);

    // 5) 필드 기록 (오름차순)
    for (const auto& [field_num, value] : fields_) {
        encode_field(field_num, value, out);
    }

    return out;
}

// ═══════════════════════════════════════════════════════════════════════════════
// deserialize
// ═══════════════════════════════════════════════════════════════════════════════

int Message::deserialize(const uint8_t* buf, int len) {
    if (len < 4) {
        throw ParseError("Buffer too short for MTI (need 4, have "
                         + std::to_string(len) + ")");
    }

    int pos = 0;

    // 1) MTI 읽기
    mti_.assign(reinterpret_cast<const char*>(buf), 4);
    pos += 4;

    // 2) Bitmap 읽기
    Bitmap bitmap;
    int bitmap_consumed = bitmap.deserialize(buf + pos, len - pos);
    if (bitmap_consumed < 0) {
        throw ParseError("Failed to parse bitmap");
    }
    pos += bitmap_consumed;

    // 3) 세트된 필드 순서대로 읽기
    auto active = bitmap.active_fields();
    for (int field_num : active) {
        std::string value;
        int consumed = decode_field(field_num, buf + pos, len - pos, value);
        if (consumed < 0) {
            throw ParseError("Failed to decode field " + std::to_string(field_num));
        }
        if (field_num == 2) {
            // PAN은 set_pan() 경로로 저장 (나중에 안전 제거 보장)
            fields_[2] = value;
        } else {
            fields_[field_num] = std::move(value);
        }
        pos += consumed;
    }

    return pos;
}

// ═══════════════════════════════════════════════════════════════════════════════
// dump
// ═══════════════════════════════════════════════════════════════════════════════

std::string Message::dump() const {
    std::ostringstream oss;

    // Bitmap 재구성 (hex 출력용)
    Bitmap bm;
    for (const auto& [k, v] : fields_) bm.set(k);

    oss << "┌─ ISO 8583 Message ──────────────────────────────────\n"
        << "│  MTI    : " << mti_ << "\n"
        << "│  Bitmap : " << bm.to_hex() << "\n"
        << "├─ Fields ────────────────────────────────────────────\n";

    for (const auto& [field_num, value] : fields_) {
        const FieldDef* def = find_field_def(field_num);
        const char*     name = def ? def->name : "Unknown";

        std::string display_value;
        if (field_num == 2) {
            display_value = mask_pan(value);   // PAN 마스킹
        } else if (field_num == 52) {
            // PIN Data: hex 표시
            std::ostringstream hex;
            for (unsigned char c : value) {
                hex << std::hex << std::uppercase
                    << std::setw(2) << std::setfill('0')
                    << static_cast<int>(c);
            }
            display_value = hex.str();
        } else {
            display_value = value;
        }

        oss << "│  F" << std::setw(3) << std::setfill(' ') << field_num
            << " [" << std::setw(40) << std::left << std::setfill(' ') << name << "] : "
            << display_value << "\n";
    }

    oss << "└─────────────────────────────────────────────────────";
    return oss.str();
}

int Message::estimated_size() const {
    int size = 4; // MTI
    bool has_secondary = false;
    for (const auto& [k, v] : fields_) {
        if (k > 64) { has_secondary = true; break; }
    }
    size += has_secondary ? 16 : 8; // Bitmap

    for (const auto& [field_num, value] : fields_) {
        const FieldDef* def = find_field_def(field_num);
        if (!def) {
            size += 3 + static_cast<int>(value.size());
        } else {
            switch (def->length_ind) {
            case LengthIndicator::FIXED:   size += def->max_len;                     break;
            case LengthIndicator::LLVAR:   size += 2 + static_cast<int>(value.size()); break;
            case LengthIndicator::LLLVAR:  size += 3 + static_cast<int>(value.size()); break;
            }
        }
    }
    return size;
}

} // namespace payment::iso8583
