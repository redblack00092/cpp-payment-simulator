#include "emv/crypto.hpp"
#include "emv/tlv.hpp"
#include "iso8583/message.hpp"
#include "network/terminal_client.hpp"
#include "network/van_server.hpp"
#include "pki/tls_context.hpp"
#include "pki/x509_builder.hpp"

#include <gtest/gtest.h>

using namespace payment;
using namespace payment::emv;

// ═══════════════════════════════════════════════════════════════════════════════
// 헬퍼
// ═══════════════════════════════════════════════════════════════════════════════

static TransactionData make_test_txn() {
    TransactionData td;
    td.amount_auth      = {0x00, 0x00, 0x00, 0x00, 0x10, 0x00}; // 1000원
    td.amount_other     = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    td.terminal_country = {0x04, 0x10};                           // 한국(410)
    td.tvr              = {0x00, 0x00, 0x00, 0x00, 0x00};
    td.currency_code    = {0x04, 0x10};
    td.txn_date         = {0x26, 0x04, 0x17};                    // 2026-04-17
    td.txn_type         = 0x00;                                   // Purchase
    td.un               = {0xDE, 0xAD, 0xBE, 0xEF};
    td.aip              = {0x39, 0x00};
    td.atc              = {0x00, 0x05};
    td.iad              = {0x06, 0x01, 0x0A, 0x03, 0xA0, 0x00, 0x00};
    return td;
}

// ═══════════════════════════════════════════════════════════════════════════════
// TLV Parser 테스트
// ═══════════════════════════════════════════════════════════════════════════════

TEST(TlvParser, SingleByteTag_Primitive) {
    // Tag 0x82 (AIP), Length 0x02, Value 0x39 0x00
    std::vector<uint8_t> data = {0x82, 0x02, 0x39, 0x00};
    auto nodes = TlvParser::parse(data);
    ASSERT_EQ(nodes.size(), 1u);
    EXPECT_EQ(nodes[0].tag, static_cast<TagId>(0x82));
    EXPECT_EQ(nodes[0].value, (std::vector<uint8_t>{0x39, 0x00}));
    EXPECT_FALSE(nodes[0].is_constructed());
}

TEST(TlvParser, TwoByteTag) {
    // Tag 0x9F26 (AC), Length 0x08, Value 8 bytes
    std::vector<uint8_t> data = {0x9F, 0x26, 0x08,
                                  0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    auto nodes = TlvParser::parse(data);
    ASSERT_EQ(nodes.size(), 1u);
    EXPECT_EQ(nodes[0].tag, static_cast<TagId>(0x9F26));
    ASSERT_EQ(nodes[0].value.size(), 8u);
    EXPECT_EQ(nodes[0].value[0], 0x01);
    EXPECT_EQ(nodes[0].value[7], 0x08);
}

TEST(TlvParser, ConstructedTag) {
    // Tag 0x6F (FCI Template, constructed), contains Tag 0x84 (DF Name)
    std::vector<uint8_t> inner = {0x84, 0x07,
                                   0xA0, 0x00, 0x00, 0x00, 0x03, 0x10, 0x10};
    std::vector<uint8_t> data;
    data.push_back(0x6F);
    data.push_back(static_cast<uint8_t>(inner.size()));
    data.insert(data.end(), inner.begin(), inner.end());

    auto nodes = TlvParser::parse(data);
    ASSERT_EQ(nodes.size(), 1u);
    EXPECT_EQ(nodes[0].tag, static_cast<TagId>(0x6F));
    EXPECT_TRUE(nodes[0].is_constructed());
    ASSERT_EQ(nodes[0].children.size(), 1u);
    EXPECT_EQ(nodes[0].children[0].tag, static_cast<TagId>(0x84));
}

TEST(TlvParser, LongFormLength) {
    // Tag 0x9F10, long-form length 0x81 0x82 (130 bytes), value 130 zero bytes
    std::vector<uint8_t> data = {0x9F, 0x10, 0x81, 0x82};
    data.insert(data.end(), 130, 0xAA);

    auto nodes = TlvParser::parse(data);
    ASSERT_EQ(nodes.size(), 1u);
    EXPECT_EQ(nodes[0].tag, static_cast<TagId>(0x9F10));
    EXPECT_EQ(nodes[0].value.size(), 130u);
    EXPECT_EQ(nodes[0].value[0], 0xAA);
}

TEST(TlvParser, MultiplePrimitiveTags) {
    // 82 02 39 00 | 95 05 00 00 00 00 00
    std::vector<uint8_t> data = {
        0x82, 0x02, 0x39, 0x00,
        0x95, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    auto nodes = TlvParser::parse(data);
    ASSERT_EQ(nodes.size(), 2u);
    EXPECT_EQ(nodes[0].tag, tags::AIP);
    EXPECT_EQ(nodes[1].tag, tags::TVR);
}

TEST(TlvParser, NestedConstructed) {
    // 61 (AppTemplate) → contains 4F (AID) + 50 (Label)
    std::vector<uint8_t> inner = {
        0x4F, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x03, 0x10, 0x10,
        0x50, 0x04, 'V', 'I', 'S', 'A'
    };
    std::vector<uint8_t> data;
    data.push_back(0x61);
    data.push_back(static_cast<uint8_t>(inner.size()));
    data.insert(data.end(), inner.begin(), inner.end());

    auto nodes = TlvParser::parse(data);
    ASSERT_EQ(nodes.size(), 1u);
    EXPECT_EQ(nodes[0].children.size(), 2u);
    EXPECT_EQ(nodes[0].children[0].tag, static_cast<TagId>(0x4F));
    EXPECT_EQ(nodes[0].children[1].tag, static_cast<TagId>(0x50));
}

TEST(TlvParser, TruncatedTag_Throws) {
    std::vector<uint8_t> data = {0x9F}; // multi-byte tag 시작만 있음
    EXPECT_THROW(TlvParser::parse(data), TlvError);
}

TEST(TlvParser, TruncatedValue_Throws) {
    std::vector<uint8_t> data = {0x82, 0x05, 0x00, 0x00}; // length=5, only 2 bytes
    EXPECT_THROW(TlvParser::parse(data), TlvError);
}

TEST(TlvParser, FindTlv) {
    std::vector<uint8_t> data = {
        0x82, 0x02, 0x39, 0x00,
        0x9F, 0x36, 0x02, 0x00, 0x05
    };
    auto nodes = TlvParser::parse(data);
    const TlvNode* aip = find_tlv(nodes, tags::AIP);
    ASSERT_NE(aip, nullptr);
    EXPECT_EQ(aip->tag, tags::AIP);

    const TlvNode* none = find_tlv(nodes, tags::AC);
    EXPECT_EQ(none, nullptr);
}

// ═══════════════════════════════════════════════════════════════════════════════
// TLV Builder 테스트
// ═══════════════════════════════════════════════════════════════════════════════

TEST(TlvBuilder, PrimitiveSingleByte) {
    auto data = TlvBuilder().add(tags::TXN_TYPE, uint8_t(0x00)).build();
    // 0x9C 0x01 0x00
    ASSERT_EQ(data.size(), 3u);
    EXPECT_EQ(data[0], 0x9C);
    EXPECT_EQ(data[1], 0x01);
    EXPECT_EQ(data[2], 0x00);
}

TEST(TlvBuilder, TwoByteTag) {
    std::vector<uint8_t> arqc = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    auto data = TlvBuilder().add(tags::AC, arqc).build();
    // 0x9F 0x26 0x08 + 8 bytes
    ASSERT_EQ(data.size(), 11u);
    EXPECT_EQ(data[0], 0x9F);
    EXPECT_EQ(data[1], 0x26);
    EXPECT_EQ(data[2], 0x08);
}

TEST(TlvBuilder, ConstructedTag) {
    std::vector<TlvNode> children;
    TlvNode child;
    child.tag   = 0x50;
    child.value = {'V', 'I', 'S', 'A'};
    children.push_back(child);

    auto data = TlvBuilder().add_constructed(tags::APP_TEMPLATE, children).build();
    // 0x61 0x06 0x50 0x04 V I S A
    ASSERT_EQ(data.size(), 8u);
    EXPECT_EQ(data[0], 0x61);
    EXPECT_EQ(data[1], 0x06);
    EXPECT_EQ(data[2], 0x50);
}

TEST(TlvBuilder, RoundTrip) {
    TransactionData td = make_test_txn();
    EmvCrypto::IccKey key = EmvCrypto::test_icc_key();
    auto arqc = EmvCrypto::generate_arqc(key, td);
    auto field55 = EmvCrypto::build_field55(td, arqc);

    // 파싱 후 다시 빌드해도 동일해야 함
    auto nodes = TlvParser::parse(field55);
    auto repacked = TlvBuilder::pack(nodes);
    EXPECT_EQ(field55, repacked);
}

// ═══════════════════════════════════════════════════════════════════════════════
// ARQC / ARPC 크립토그램 테스트
// ═══════════════════════════════════════════════════════════════════════════════

TEST(EmvCrypto, ArqcInput_Length) {
    TransactionData td = make_test_txn();
    auto input = EmvCrypto::build_arqc_input(td);
    EXPECT_EQ(input.size(), 33u);
}

TEST(EmvCrypto, Arqc_Deterministic) {
    TransactionData td = make_test_txn();
    EmvCrypto::IccKey key = EmvCrypto::test_icc_key();

    auto arqc1 = EmvCrypto::generate_arqc(key, td);
    auto arqc2 = EmvCrypto::generate_arqc(key, td);
    EXPECT_EQ(arqc1, arqc2);
}

TEST(EmvCrypto, Arqc_VerifyValid) {
    TransactionData td = make_test_txn();
    EmvCrypto::IccKey key = EmvCrypto::test_icc_key();
    auto arqc = EmvCrypto::generate_arqc(key, td);
    EXPECT_TRUE(EmvCrypto::verify_arqc(key, td, arqc));
}

TEST(EmvCrypto, Arqc_VerifyTampered) {
    TransactionData td = make_test_txn();
    EmvCrypto::IccKey key = EmvCrypto::test_icc_key();
    auto arqc = EmvCrypto::generate_arqc(key, td);

    // 크립토그램 첫 바이트 변조
    arqc[0] ^= 0xFF;
    EXPECT_FALSE(EmvCrypto::verify_arqc(key, td, arqc));
}

TEST(EmvCrypto, Arqc_WrongKey_Fails) {
    TransactionData td = make_test_txn();
    EmvCrypto::IccKey key1 = EmvCrypto::test_icc_key();
    EmvCrypto::IccKey key2 = key1;
    key2[0] ^= 0x01;

    auto arqc = EmvCrypto::generate_arqc(key1, td);
    EXPECT_FALSE(EmvCrypto::verify_arqc(key2, td, arqc));
}

TEST(EmvCrypto, Arpc_GenerateAndVerify) {
    TransactionData td = make_test_txn();
    EmvCrypto::IccKey key = EmvCrypto::test_icc_key();
    auto arqc = EmvCrypto::generate_arqc(key, td);
    uint16_t arc = 0x0000;  // Approved

    auto arpc = EmvCrypto::generate_arpc(key, arqc, arc);
    EXPECT_EQ(arpc.size(), 8u);
    EXPECT_TRUE(EmvCrypto::verify_arpc(key, arqc, arc, arpc));
}

TEST(EmvCrypto, Arpc_TamperedArqc_Fails) {
    TransactionData td = make_test_txn();
    EmvCrypto::IccKey key = EmvCrypto::test_icc_key();
    auto arqc = EmvCrypto::generate_arqc(key, td);
    uint16_t arc = 0x0000;

    auto arpc = EmvCrypto::generate_arpc(key, arqc, arc);
    arqc[3] ^= 0xFF;
    EXPECT_FALSE(EmvCrypto::verify_arpc(key, arqc, arc, arpc));
}

// ═══════════════════════════════════════════════════════════════════════════════
// Field 55 패킹/언패킹 테스트
// ═══════════════════════════════════════════════════════════════════════════════

TEST(EmvCrypto, Field55_RoundTrip) {
    TransactionData td = make_test_txn();
    EmvCrypto::IccKey key = EmvCrypto::test_icc_key();
    auto arqc = EmvCrypto::generate_arqc(key, td);

    auto field55 = EmvCrypto::build_field55(td, arqc);
    EXPECT_FALSE(field55.empty());

    EmvCrypto::ArqcBytes arqc_parsed{};
    auto td2 = EmvCrypto::parse_field55(field55, &arqc_parsed);

    EXPECT_EQ(arqc_parsed, arqc);
    EXPECT_EQ(td2.aip,    td.aip);
    EXPECT_EQ(td2.tvr,    td.tvr);
    EXPECT_EQ(td2.un,     td.un);
    EXPECT_EQ(td2.atc,    td.atc);
    EXPECT_EQ(td2.amount_auth, td.amount_auth);
    EXPECT_EQ(td2.iad,    td.iad);
}

TEST(EmvCrypto, Field55Response_ParseTag91) {
    EmvCrypto::IccKey key = EmvCrypto::test_icc_key();
    EmvCrypto::ArqcBytes arqc = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    uint16_t arc = 0x3030;  // "00"

    auto arpc = EmvCrypto::generate_arpc(key, arqc, arc);
    auto resp55 = EmvCrypto::build_field55_response(arpc, arc);

    // Tag 91 파싱 확인
    auto nodes = TlvParser::parse(resp55);
    const TlvNode* issuer = find_tlv(nodes, tags::ISSUER_AUTH);
    ASSERT_NE(issuer, nullptr);
    ASSERT_EQ(issuer->value.size(), 10u);  // ARPC(8) + ARC(2)

    // ARPC 검증
    EmvCrypto::ArpcBytes arpc_parsed;
    std::copy(issuer->value.begin(), issuer->value.begin() + 8, arpc_parsed.begin());
    EXPECT_EQ(arpc_parsed, arpc);

    // ARC 검증
    uint16_t arc_parsed = (static_cast<uint16_t>(issuer->value[8]) << 8) | issuer->value[9];
    EXPECT_EQ(arc_parsed, arc);
}

// ═══════════════════════════════════════════════════════════════════════════════
// AID 선택 테스트
// ═══════════════════════════════════════════════════════════════════════════════

TEST(AidSelector, ExactMatch) {
    AidSelector sel;
    sel.add_supported(AidSelector::visa_credit_aid());

    AppInfo visa;
    visa.aid      = AidSelector::visa_credit_aid();
    visa.label    = "VISA CREDIT";
    visa.priority = 1;

    auto result = sel.select({visa});
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->label, "VISA CREDIT");
}

TEST(AidSelector, PartialMatch) {
    AidSelector sel;
    // 5바이트 prefix만 등록
    sel.add_supported({0xA0, 0x00, 0x00, 0x00, 0x03});

    AppInfo visa;
    visa.aid      = AidSelector::visa_credit_aid();  // 7바이트
    visa.label    = "VISA";
    visa.priority = 1;

    auto result = sel.select({visa});
    ASSERT_TRUE(result.has_value());
}

TEST(AidSelector, PriorityOrder) {
    AidSelector sel;
    sel.add_supported(AidSelector::visa_credit_aid());
    sel.add_supported(AidSelector::mastercard_aid());

    AppInfo mc;
    mc.aid      = AidSelector::mastercard_aid();
    mc.label    = "Mastercard";
    mc.priority = 1;

    AppInfo visa;
    visa.aid      = AidSelector::visa_credit_aid();
    visa.label    = "Visa";
    visa.priority = 2;

    // priority 1이 먼저 선택돼야 함
    auto result = sel.select({visa, mc});
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->label, "Mastercard");
}

TEST(AidSelector, NoMatch) {
    AidSelector sel;
    sel.add_supported(AidSelector::visa_credit_aid());

    AppInfo mc;
    mc.aid      = AidSelector::mastercard_aid();
    mc.label    = "Mastercard";
    mc.priority = 1;

    auto result = sel.select({mc});
    EXPECT_FALSE(result.has_value());
}

// ═══════════════════════════════════════════════════════════════════════════════
// EMV 통합 테스트 (mTLS over ISO 8583 + Field 55)
// ═══════════════════════════════════════════════════════════════════════════════

class EmvIntegrationFixture : public testing::Test {
protected:
    static void SetUpTestSuite() {
        chain_ = new pki::PkiChain(pki::PkiFactory::build_test_chain());
    }
    static void TearDownTestSuite() {
        delete chain_;
        chain_ = nullptr;
    }
    static pki::PkiChain* chain_;
};

pki::PkiChain* EmvIntegrationFixture::chain_ = nullptr;

/// EMV ARQC를 포함한 0200 메시지 생성
static iso8583::Message make_emv_auth_request(const std::vector<uint8_t>& field55) {
    iso8583::Message req(iso8583::mti::AUTH_REQ);
    req.set_pan("4111111111111111");
    req.set_field(3,  "000000");
    req.set_field(4,  "000000010000");
    req.set_field(7,  "0417120000");
    req.set_field(11, "000002");
    req.set_field(12, "120000");
    req.set_field(13, "0417");
    req.set_field(37, "RETREF000002");
    req.set_field(41, "TID00001");
    req.set_field(49, "410");
    // Field 55: EMV 데이터 (binary field, hex string으로 인코딩)
    // ISO 8583 Message 클래스는 field 55를 hex string으로 다룸
    std::string hex;
    hex.reserve(field55.size() * 2);
    for (uint8_t b : field55) {
        char buf[3];
        snprintf(buf, sizeof(buf), "%02X", b);
        hex += buf;
    }
    req.set_field(55, hex);
    return req;
}

TEST_F(EmvIntegrationFixture, EmvFlow_ValidArqc_Approved) {
    // ── 서버 설정 ──────────────────────────────────────────────────────────────
    auto van_ctx = pki::TlsContext::make_server(
        chain_->van_chain_pem,
        chain_->van_key_pem,
        chain_->ca_bundle_pem,
        chain_->inter_crl_empty_pem);

    // EMV 인식 VAN 핸들러 (Field 55 ARQC 검증 + ARPC 생성)
    auto emv_handler = [](const std::vector<uint8_t>& req_bytes) -> std::vector<uint8_t> {
        using namespace payment::iso8583;
        using namespace payment::emv;

        Message req;
        req.deserialize(req_bytes.data(), static_cast<int>(req_bytes.size()));

        // Field 55 추출
        auto f55_hex = req.get_field(55);
        if (!f55_hex) {
            Message resp(mti::AUTH_RESP);
            resp.set_field(39, "55");  // Missing required field
            return resp.serialize();
        }

        // Hex → bytes
        std::vector<uint8_t> f55_bytes;
        const auto& hex = *f55_hex;
        for (size_t i = 0; i + 1 < hex.size(); i += 2) {
            uint8_t b = static_cast<uint8_t>(
                std::stoi(hex.substr(i, 2), nullptr, 16));
            f55_bytes.push_back(b);
        }

        // ARQC 파싱
        EmvCrypto::ArqcBytes arqc{};
        auto td = EmvCrypto::parse_field55(f55_bytes, &arqc);

        // ARQC 검증
        auto icc_key = EmvCrypto::test_icc_key();
        if (!EmvCrypto::verify_arqc(icc_key, td, arqc)) {
            Message resp(mti::AUTH_RESP);
            resp.set_field(39, "05");  // Do not honour (invalid cryptogram)
            return resp.serialize();
        }

        // 승인 → ARPC 생성
        uint16_t arc = 0x3030;  // "00" approved
        auto arpc = EmvCrypto::generate_arpc(icc_key, arqc, arc);
        auto resp_f55 = EmvCrypto::build_field55_response(arpc, arc);

        // 응답 메시지 조립
        std::string mti = req.mti();
        mti[2] = static_cast<char>(mti[2] + 1);
        Message resp(mti);

        for (int f : {2, 3, 4, 7, 11, 12, 13, 37, 41, 49}) {
            auto v = req.get_field(f);
            if (v) resp.set_field(f, *v);
        }
        auto pan = req.get_field(2);
        if (pan) resp.set_pan(*pan);

        resp.set_field(38, "APPR01");
        resp.set_field(39, "00");

        std::string resp_hex;
        resp_hex.reserve(resp_f55.size() * 2);
        for (uint8_t b : resp_f55) {
            char buf[3];
            snprintf(buf, sizeof(buf), "%02X", b);
            resp_hex += buf;
        }
        resp.set_field(55, resp_hex);

        return resp.serialize();
    };

    network::VanServer server(std::move(van_ctx), 0);
    server.set_handler(emv_handler);
    server.start();
    ASSERT_TRUE(server.wait_ready(2000));

    // ── 클라이언트 설정 ────────────────────────────────────────────────────────
    auto term_ctx = pki::TlsContext::make_client(
        chain_->terminal_chain_pem,
        chain_->terminal_key_pem,
        chain_->ca_bundle_pem);

    network::TerminalClient client(std::move(term_ctx));
    ASSERT_TRUE(client.connect("127.0.0.1", server.port(), 5000));

    // ── EMV 거래 데이터 + ARQC 생성 ────────────────────────────────────────────
    TransactionData td = make_test_txn();
    auto icc_key = EmvCrypto::test_icc_key();
    auto arqc    = EmvCrypto::generate_arqc(icc_key, td);
    auto field55 = EmvCrypto::build_field55(td, arqc);

    // ── 0200 전송 ──────────────────────────────────────────────────────────────
    auto req_msg  = make_emv_auth_request(field55);
    auto req_bytes = req_msg.serialize();
    auto resp_bytes = client.send_recv(req_bytes, 5000);

    // ── 응답 검증 ──────────────────────────────────────────────────────────────
    iso8583::Message resp;
    resp.deserialize(resp_bytes.data(), static_cast<int>(resp_bytes.size()));

    EXPECT_EQ(resp.mti(), iso8583::mti::AUTH_RESP);
    auto rc = resp.get_field(39);
    ASSERT_TRUE(rc.has_value());
    EXPECT_EQ(*rc, "00");

    // Field 55 응답에서 ARPC 파싱
    auto f55_resp_hex = resp.get_field(55);
    ASSERT_TRUE(f55_resp_hex.has_value());

    std::vector<uint8_t> f55_resp_bytes;
    const auto& hex = *f55_resp_hex;
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        f55_resp_bytes.push_back(
            static_cast<uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16)));
    }

    auto resp_nodes = TlvParser::parse(f55_resp_bytes);
    const TlvNode* issuer_auth = find_tlv(resp_nodes, tags::ISSUER_AUTH);
    ASSERT_NE(issuer_auth, nullptr);
    ASSERT_EQ(issuer_auth->value.size(), 10u);

    EmvCrypto::ArpcBytes arpc_parsed{};
    std::copy(issuer_auth->value.begin(), issuer_auth->value.begin() + 8,
              arpc_parsed.begin());
    uint16_t arc_parsed = (static_cast<uint16_t>(issuer_auth->value[8]) << 8)
                         | issuer_auth->value[9];

    EXPECT_TRUE(EmvCrypto::verify_arpc(icc_key, arqc, arc_parsed, arpc_parsed));

    client.disconnect();
    server.stop();
}

TEST_F(EmvIntegrationFixture, EmvFlow_TamperedArqc_Declined) {
    auto van_ctx = pki::TlsContext::make_server(
        chain_->van_chain_pem,
        chain_->van_key_pem,
        chain_->ca_bundle_pem,
        chain_->inter_crl_empty_pem);

    // 위와 동일한 EMV 핸들러를 재사용
    auto emv_handler = [](const std::vector<uint8_t>& req_bytes) -> std::vector<uint8_t> {
        using namespace payment::iso8583;
        using namespace payment::emv;

        Message req;
        req.deserialize(req_bytes.data(), static_cast<int>(req_bytes.size()));

        auto f55_hex = req.get_field(55);
        if (!f55_hex) {
            Message resp(mti::AUTH_RESP);
            resp.set_field(39, "55");
            return resp.serialize();
        }

        std::vector<uint8_t> f55_bytes;
        for (size_t i = 0; i + 1 < f55_hex->size(); i += 2)
            f55_bytes.push_back(static_cast<uint8_t>(
                std::stoi(f55_hex->substr(i, 2), nullptr, 16)));

        EmvCrypto::ArqcBytes arqc{};
        auto td = EmvCrypto::parse_field55(f55_bytes, &arqc);

        auto icc_key = EmvCrypto::test_icc_key();
        if (!EmvCrypto::verify_arqc(icc_key, td, arqc)) {
            Message resp(mti::AUTH_RESP);
            resp.set_field(39, "05");
            return resp.serialize();
        }

        Message resp(mti::AUTH_RESP);
        resp.set_field(39, "00");
        return resp.serialize();
    };

    network::VanServer server(std::move(van_ctx), 0);
    server.set_handler(emv_handler);
    server.start();
    ASSERT_TRUE(server.wait_ready(2000));

    auto term_ctx = pki::TlsContext::make_client(
        chain_->terminal_chain_pem,
        chain_->terminal_key_pem,
        chain_->ca_bundle_pem);

    network::TerminalClient client(std::move(term_ctx));
    ASSERT_TRUE(client.connect("127.0.0.1", server.port(), 5000));

    // ARQC 변조
    TransactionData td = make_test_txn();
    auto icc_key = EmvCrypto::test_icc_key();
    auto arqc    = EmvCrypto::generate_arqc(icc_key, td);
    arqc[0] ^= 0xFF;  // 변조!
    auto field55 = EmvCrypto::build_field55(td, arqc);

    auto req_msg   = make_emv_auth_request(field55);
    auto req_bytes = req_msg.serialize();
    auto resp_bytes = client.send_recv(req_bytes, 5000);

    iso8583::Message resp;
    resp.deserialize(resp_bytes.data(), static_cast<int>(resp_bytes.size()));

    auto rc = resp.get_field(39);
    ASSERT_TRUE(rc.has_value());
    EXPECT_EQ(*rc, "05");  // 거절

    client.disconnect();
    server.stop();
}
