#pragma once

#include "types.hpp"
#include <cstring>

/**
 * @file field_defs.hpp
 * @brief ISO 8583 필드 정의 테이블
 *
 * 실제 한국 VAN사 통신에 사용되는 주요 필드 목록.
 * 전체 표준은 ISO 8583-1:2003 참조.
 */

namespace payment::iso8583 {

// clang-format off
inline constexpr FieldDef FIELD_TABLE[] = {
//  num   name                                           type        length_ind          max_len
    {  2, "Primary Account Number (PAN)",                FieldType::N,   LengthIndicator::LLVAR,   19 },
    {  3, "Processing Code",                             FieldType::N,   LengthIndicator::FIXED,    6 },
    {  4, "Amount, Transaction",                         FieldType::N,   LengthIndicator::FIXED,   12 },
    {  5, "Amount, Settlement",                          FieldType::N,   LengthIndicator::FIXED,   12 },
    {  7, "Transmission Date & Time (MMDDhhmmss)",       FieldType::N,   LengthIndicator::FIXED,   10 },
    { 11, "Systems Trace Audit Number (STAN)",           FieldType::N,   LengthIndicator::FIXED,    6 },
    { 12, "Time, Local Transaction (hhmmss)",            FieldType::N,   LengthIndicator::FIXED,    6 },
    { 13, "Date, Local Transaction (MMDD)",              FieldType::N,   LengthIndicator::FIXED,    4 },
    { 14, "Date, Expiration (YYMM)",                     FieldType::N,   LengthIndicator::FIXED,    4 },
    { 15, "Date, Settlement (MMDD)",                     FieldType::N,   LengthIndicator::FIXED,    4 },
    { 18, "Merchant Category Code (MCC)",                FieldType::N,   LengthIndicator::FIXED,    4 },
    { 22, "POS Entry Mode",                              FieldType::N,   LengthIndicator::FIXED,    3 },
    { 23, "Card Sequence Number",                        FieldType::N,   LengthIndicator::FIXED,    3 },
    { 25, "POS Condition Code",                          FieldType::N,   LengthIndicator::FIXED,    2 },
    { 28, "Amount, Transaction Fee (d/cNNNNNNNN)",       FieldType::XN,  LengthIndicator::FIXED,    9 },
    { 32, "Acquiring Institution ID Code",               FieldType::N,   LengthIndicator::LLVAR,   11 },
    { 35, "Track 2 Data",                                FieldType::Z,   LengthIndicator::LLVAR,   37 },
    { 37, "Retrieval Reference Number",                  FieldType::AN,  LengthIndicator::FIXED,   12 },
    { 38, "Authorization Identification Response",       FieldType::AN,  LengthIndicator::FIXED,    6 },
    { 39, "Response Code",                               FieldType::AN,  LengthIndicator::FIXED,    2 },
    { 41, "Card Acceptor Terminal ID",                   FieldType::ANS, LengthIndicator::FIXED,    8 },
    { 42, "Card Acceptor ID Code",                       FieldType::ANS, LengthIndicator::FIXED,   15 },
    { 43, "Card Acceptor Name/Location",                 FieldType::ANS, LengthIndicator::FIXED,   40 },
    { 48, "Additional Data — Private (LLLVAR)",          FieldType::ANS, LengthIndicator::LLLVAR, 999 },
    { 49, "Currency Code, Transaction (ISO 4217)",       FieldType::N,   LengthIndicator::FIXED,    3 },
    { 52, "PIN Data (encrypted, 8 bytes)",               FieldType::B,   LengthIndicator::FIXED,    8 },
    { 55, "ICC Data / EMVco TLV (LLLVAR)",               FieldType::B,   LengthIndicator::LLLVAR, 255 },
    { 56, "Original Data Elements",                      FieldType::N,   LengthIndicator::LLLVAR,  35 },
    { 60, "Reserved National — Terminal Info",           FieldType::ANS, LengthIndicator::LLLVAR, 999 },
    { 62, "Reserved Private — Installment Info",         FieldType::ANS, LengthIndicator::LLLVAR, 999 },
    { 63, "Reserved Private — Additional Info",          FieldType::ANS, LengthIndicator::LLLVAR, 999 },
    { 70, "Network Management Info Code",                FieldType::N,   LengthIndicator::FIXED,    3 },
};
// clang-format on

inline constexpr int FIELD_TABLE_SIZE =
    static_cast<int>(sizeof(FIELD_TABLE) / sizeof(FIELD_TABLE[0]));

/// 필드 번호로 FieldDef 조회. 없으면 nullptr 반환.
inline const FieldDef* find_field_def(int field_num) noexcept {
    for (int i = 0; i < FIELD_TABLE_SIZE; ++i) {
        if (FIELD_TABLE[i].num == field_num) {
            return &FIELD_TABLE[i];
        }
    }
    return nullptr;
}

} // namespace payment::iso8583
