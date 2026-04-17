#include "iso8583/bitmap.hpp"
#include "iso8583/message.hpp"
#include "iso8583/types.hpp"

#include <gtest/gtest.h>
#include <cstring>

using namespace payment::iso8583;

// ═══════════════════════════════════════════════════════════════════════════════
// Bitmap 테스트
// ═══════════════════════════════════════════════════════════════════════════════

TEST(BitmapTest, SetAndTest) {
    Bitmap bm;
    bm.set(2);
    bm.set(3);
    bm.set(64);

    EXPECT_TRUE(bm.test(2));
    EXPECT_TRUE(bm.test(3));
    EXPECT_TRUE(bm.test(64));
    EXPECT_FALSE(bm.test(1));
    EXPECT_FALSE(bm.test(4));
}

TEST(BitmapTest, ClearBit) {
    Bitmap bm;
    bm.set(11);
    EXPECT_TRUE(bm.test(11));
    bm.clear(11);
    EXPECT_FALSE(bm.test(11));
}

TEST(BitmapTest, NeedsSecondary_False) {
    Bitmap bm;
    bm.set(2);
    bm.set(63);
    EXPECT_FALSE(bm.needs_secondary());
}

TEST(BitmapTest, NeedsSecondary_True) {
    Bitmap bm;
    // Secondary Bitmap은 field 65-128에 해당.
    // Field 55는 Primary Bitmap(1-64) 범위이므로, Field 70(Network Mgmt)을 사용.
    bm.set(70); // Network Management Info Code – Secondary 영역 (field 65-128)
    EXPECT_TRUE(bm.needs_secondary());
}

TEST(BitmapTest, SerializeDeserialize_Primary) {
    Bitmap bm;
    bm.set(2);   // PAN
    bm.set(3);   // Processing Code
    bm.set(4);   // Amount
    bm.set(11);  // STAN
    bm.set(49);  // Currency

    uint8_t buf[16] = {};
    int written = bm.serialize(buf, sizeof(buf));
    EXPECT_EQ(written, 8); // Secondary 불필요

    Bitmap bm2;
    int consumed = bm2.deserialize(buf, written);
    EXPECT_EQ(consumed, 8);

    EXPECT_TRUE(bm2.test(2));
    EXPECT_TRUE(bm2.test(3));
    EXPECT_TRUE(bm2.test(4));
    EXPECT_TRUE(bm2.test(11));
    EXPECT_TRUE(bm2.test(49));
    EXPECT_FALSE(bm2.test(1));
    EXPECT_FALSE(bm2.test(5));
}

TEST(BitmapTest, SerializeDeserialize_Secondary) {
    Bitmap bm;
    bm.set(2);
    bm.set(70); // Network Mgmt – Secondary 영역 필요 (field 65-128)

    uint8_t buf[16] = {};
    int written = bm.serialize(buf, sizeof(buf));
    EXPECT_EQ(written, 16); // Secondary 포함
    EXPECT_TRUE(buf[0] & 0x80); // Field 1(Secondary-present) 세트 확인

    Bitmap bm2;
    int consumed = bm2.deserialize(buf, written);
    EXPECT_EQ(consumed, 16);

    EXPECT_TRUE(bm2.test(2));
    EXPECT_TRUE(bm2.test(70));
    EXPECT_FALSE(bm2.test(3));
}

TEST(BitmapTest, ActiveFields) {
    Bitmap bm;
    bm.set(2);
    bm.set(4);
    bm.set(11);

    auto fields = bm.active_fields();
    ASSERT_EQ(fields.size(), 3u);
    EXPECT_EQ(fields[0], 2);
    EXPECT_EQ(fields[1], 4);
    EXPECT_EQ(fields[2], 11);
}

TEST(BitmapTest, ToHex_NotEmpty) {
    Bitmap bm;
    bm.set(2);
    std::string hex = bm.to_hex();
    EXPECT_FALSE(hex.empty());
    // Field 2 → byte[0] bit6 = 0x40
    EXPECT_EQ(hex.substr(0, 2), "40");
}

TEST(BitmapTest, BitMapping) {
    // Field 1 → byte[0] bit7 → 0x80
    // Field 8 → byte[0] bit0 → 0x01
    // Field 9 → byte[1] bit7 → 0x80
    Bitmap bm;
    bm.set(8);
    uint8_t buf[8] = {};
    bm.serialize(buf, 8);
    EXPECT_EQ(buf[0], 0x01);

    bm.clear(8);
    bm.set(9);
    bm.serialize(buf, 8);
    EXPECT_EQ(buf[0], 0x00);
    EXPECT_EQ(buf[1], 0x80);
}

// ═══════════════════════════════════════════════════════════════════════════════
// PAN 마스킹 테스트
// ═══════════════════════════════════════════════════════════════════════════════

TEST(PanMaskTest, Standard16DigitCard) {
    EXPECT_EQ(mask_pan("4111111111111111"), "411111******1111");
}

TEST(PanMaskTest, Standard19DigitCard) {
    std::string pan = "4111111111111111111"; // 19 digits
    std::string masked = mask_pan(pan);
    EXPECT_EQ(masked.substr(0, 6), "411111");
    EXPECT_EQ(masked.substr(masked.size() - 4), "1111");
    EXPECT_EQ(masked.size(), pan.size());
    // 중간은 모두 '*'
    for (std::size_t i = 6; i < masked.size() - 4; ++i) {
        EXPECT_EQ(masked[i], '*');
    }
}

TEST(PanMaskTest, ShortPanFullyMasked) {
    std::string short_pan = "123456789"; // 9 digits (≤10)
    std::string masked = mask_pan(short_pan);
    EXPECT_EQ(masked, std::string(9, '*'));
}

TEST(PanMaskTest, Exactly10Digits) {
    // 10자리: BIN(6) + 0개 마스킹 + 4자리
    EXPECT_EQ(mask_pan("1234561234"), "123456" "1234");
}

// ═══════════════════════════════════════════════════════════════════════════════
// Message 빌드 테스트 (승인 요청 0200)
// ═══════════════════════════════════════════════════════════════════════════════

TEST(MessageTest, BuildAuthRequest_0200) {
    Message req(mti::AUTH_REQ);
    EXPECT_EQ(req.mti(), "0200");

    req.set_pan("4111111111111111");
    req.set_field(3,  "000000");        // Processing Code
    req.set_field(4,  "000000010000");  // Amount: 100.00
    req.set_field(7,  "0415143022");    // Tx Date/Time
    req.set_field(11, "000001");        // STAN
    req.set_field(12, "143022");        // Local Time
    req.set_field(13, "0415");          // Local Date
    req.set_field(14, "2612");          // Expiry YYMM
    req.set_field(22, "051");           // POS Entry Mode (chip)
    req.set_field(41, "TERM0001");      // Terminal ID
    req.set_field(42, "MERCHANT000001 "); // Merchant ID (15자)
    req.set_field(49, "410");           // KRW

    EXPECT_TRUE(req.has_field(2));
    EXPECT_TRUE(req.has_field(4));
    EXPECT_TRUE(req.has_field(49));
    EXPECT_FALSE(req.has_field(39));

    // PAN 마스킹 확인
    EXPECT_EQ(req.get_masked_pan(), "411111******1111");

    // 원본 PAN은 get_field(2)로 접근 가능 (내부 시스템)
    auto pan_opt = req.get_field(2);
    ASSERT_TRUE(pan_opt.has_value());
    EXPECT_EQ(pan_opt.value(), "4111111111111111");
}

// ═══════════════════════════════════════════════════════════════════════════════
// Message 직렬화 / 역직렬화 왕복 테스트
// ═══════════════════════════════════════════════════════════════════════════════

TEST(MessageTest, SerializeDeserialize_RoundTrip) {
    // --- 원본 메시지 빌드 ---
    Message orig(mti::AUTH_REQ);
    orig.set_pan("4111111111111111");
    orig.set_field(3,  "000000");
    orig.set_field(4,  "000000010000");
    orig.set_field(11, "000001");
    orig.set_field(12, "143022");
    orig.set_field(13, "0415");
    orig.set_field(37, "RETREF000001");
    orig.set_field(41, "TERM0001");
    orig.set_field(49, "410");

    // --- 직렬화 ---
    auto bytes = orig.serialize();
    ASSERT_FALSE(bytes.empty());

    // MTI가 앞 4바이트
    EXPECT_EQ(bytes[0], '0');
    EXPECT_EQ(bytes[1], '2');
    EXPECT_EQ(bytes[2], '0');
    EXPECT_EQ(bytes[3], '0');

    // --- 역직렬화 ---
    Message parsed;
    int consumed = parsed.deserialize(bytes.data(), static_cast<int>(bytes.size()));
    EXPECT_EQ(consumed, static_cast<int>(bytes.size()));

    // MTI 확인
    EXPECT_EQ(parsed.mti(), "0200");

    // 각 필드 값 확인
    EXPECT_EQ(parsed.get_field(2).value_or(""),  "4111111111111111");
    EXPECT_EQ(parsed.get_field(3).value_or(""),  "000000");
    EXPECT_EQ(parsed.get_field(4).value_or(""),  "000000010000");
    EXPECT_EQ(parsed.get_field(11).value_or(""),"000001");
    EXPECT_EQ(parsed.get_field(37).value_or(""),"RETREF000001");
    EXPECT_EQ(parsed.get_field(41).value_or(""),"TERM0001");
    EXPECT_EQ(parsed.get_field(49).value_or(""),"410");
}

TEST(MessageTest, SerializeDeserialize_AuthResponse_0210) {
    // --- 승인 응답 빌드 ---
    Message resp(mti::AUTH_RESP);
    resp.set_pan("4111111111111111");
    resp.set_field(3,  "000000");
    resp.set_field(4,  "000000010000");
    resp.set_field(11, "000001");
    resp.set_field(37, "RETREF000001");
    resp.set_field(38, "AUTH01");       // Approval code
    resp.set_field(39, "00");           // Response Code (승인)
    resp.set_field(41, "TERM0001");
    resp.set_field(49, "410");

    auto bytes = resp.serialize();
    ASSERT_FALSE(bytes.empty());

    Message parsed;
    parsed.deserialize(bytes.data(), static_cast<int>(bytes.size()));

    EXPECT_EQ(parsed.mti(), "0210");
    EXPECT_EQ(parsed.get_field(38).value_or(""), "AUTH01");
    EXPECT_EQ(parsed.get_field(39).value_or(""), "00");
}

TEST(MessageTest, SerializeDeserialize_Reversal_0420) {
    // --- 취소 요청 빌드 ---
    Message rev(mti::REVERSAL_REQ);
    rev.set_pan("4111111111111111");
    rev.set_field(3,  "000000");
    rev.set_field(4,  "000000010000");
    rev.set_field(11, "000002");        // 취소 STAN
    rev.set_field(37, "RETREF000002");
    rev.set_field(41, "TERM0001");
    rev.set_field(49, "410");
    // Field 56: 원본 거래 데이터 (Original Data Elements)
    rev.set_field(56, "020000000100000415RETREF000001");

    auto bytes = rev.serialize();
    ASSERT_FALSE(bytes.empty());

    Message parsed;
    parsed.deserialize(bytes.data(), static_cast<int>(bytes.size()));

    EXPECT_EQ(parsed.mti(), "0420");
    EXPECT_EQ(parsed.get_field(11).value_or(""), "000002");
    EXPECT_FALSE(parsed.get_field(56).value().empty());
}

TEST(MessageTest, EMVField55_LLLVAR) {
    // ICC Data(Field 55)는 LLLVAR Binary 필드 – EMV TLV 데이터
    // 여기서는 더미 TLV 데이터로 테스트
    Message req(mti::AUTH_REQ);
    req.set_pan("4111111111111111");
    req.set_field(3,  "000000");
    req.set_field(4,  "000000010000");
    req.set_field(11, "000001");
    req.set_field(22, "051");  // Chip (ICC)
    req.set_field(49, "410");

    // 더미 EMV TLV (실제 카드는 수백 바이트)
    std::string emv_tlv = "\x9F\x02\x06\x00\x00\x00\x01\x00\x00"   // Amount Auth
                          "\x9F\x03\x06\x00\x00\x00\x00\x00\x00"   // Amount Other
                          "\x9F\x26\x08\x01\x23\x45\x67\x89\xAB\xCD\xEF"; // Cryptogram
    req.set_field(55, emv_tlv);

    auto bytes = req.serialize();
    ASSERT_FALSE(bytes.empty());

    Message parsed;
    int consumed = parsed.deserialize(bytes.data(), static_cast<int>(bytes.size()));
    EXPECT_EQ(consumed, static_cast<int>(bytes.size()));

    auto f55 = parsed.get_field(55);
    ASSERT_TRUE(f55.has_value());
    EXPECT_EQ(f55.value(), emv_tlv);
}

// ═══════════════════════════════════════════════════════════════════════════════
// 보안: PAN 메모리 제로화 테스트
// ═══════════════════════════════════════════════════════════════════════════════

TEST(MessageTest, SecureZero_PAN) {
    // PAN 값이 저장된 string 메모리가 제로화되는지 확인
    std::string pan = "4111111111111111";
    secure_zero_string(pan);
    for (char c : pan) {
        EXPECT_EQ(c, '\0');
    }
}

TEST(MessageTest, MaskedPAN_NotExposed_InDump) {
    Message req(mti::AUTH_REQ);
    req.set_pan("4111111111111111");
    req.set_field(3,  "000000");
    req.set_field(49, "410");

    std::string dump = req.dump();
    // 덤프에 원본 PAN이 노출되면 안 됨
    EXPECT_EQ(dump.find("4111111111111111"), std::string::npos);
    // 마스킹된 형태는 포함되어야 함
    EXPECT_NE(dump.find("411111"), std::string::npos);
}

// ═══════════════════════════════════════════════════════════════════════════════
// ParseError / BuildError 테스트
// ═══════════════════════════════════════════════════════════════════════════════

TEST(MessageTest, BuildError_InvalidMTI) {
    Message msg("12"); // 4자리 미만
    EXPECT_THROW(msg.serialize(), BuildError);
}

TEST(MessageTest, BuildError_FieldTooLong) {
    Message msg(mti::AUTH_REQ);
    // Field 3 (Processing Code) max_len=6, 7자리 입력
    EXPECT_THROW(msg.set_field(3, "0000000"), BuildError);
}

TEST(MessageTest, ParseError_ShortBuffer) {
    Message msg;
    uint8_t buf[2] = {0x02, 0x00};
    EXPECT_THROW(msg.deserialize(buf, 2), ParseError);
}

TEST(MessageTest, ParseError_TruncatedField) {
    // 유효한 헤더 후 필드 데이터가 잘린 경우
    Message orig(mti::AUTH_REQ);
    orig.set_pan("4111111111111111");
    orig.set_field(3, "000000");
    auto bytes = orig.serialize();

    // 버퍼를 의도적으로 잘라냄
    bytes.resize(bytes.size() / 2);

    Message parsed;
    EXPECT_THROW(parsed.deserialize(bytes.data(), static_cast<int>(bytes.size())),
                 ParseError);
}

// ═══════════════════════════════════════════════════════════════════════════════
// 필드 유효성 검사 추가
// ═══════════════════════════════════════════════════════════════════════════════

TEST(MessageTest, FieldOutOfRange) {
    Message msg(mti::AUTH_REQ);
    EXPECT_THROW(msg.set_field(1, "x"),   BuildError); // Field 1은 비트맵 마커
    EXPECT_THROW(msg.set_field(129, "x"), BuildError); // 범위 초과
    EXPECT_THROW(msg.set_field(0, "x"),   BuildError); // 범위 미만
}

TEST(MessageTest, RemoveField) {
    Message msg(mti::AUTH_REQ);
    msg.set_field(11, "000001");
    EXPECT_TRUE(msg.has_field(11));
    msg.remove_field(11);
    EXPECT_FALSE(msg.has_field(11));
}

TEST(MessageTest, FieldNumbers) {
    Message msg(mti::AUTH_REQ);
    msg.set_field(3, "000000");
    msg.set_field(4, "000000010000");
    msg.set_field(11, "000001");

    auto nums = msg.field_numbers();
    EXPECT_EQ(nums.size(), 3u);
    EXPECT_EQ(nums[0], 3);
    EXPECT_EQ(nums[1], 4);
    EXPECT_EQ(nums[2], 11);
}
