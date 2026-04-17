#include "emv/crypto.hpp"

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <stdexcept>

namespace payment::emv {

// ─── 내부 헬퍼 ────────────────────────────────────────────────────────────────

namespace {

/// HMAC-SHA256 계산 후 앞 8바이트 반환
EmvCrypto::ArqcBytes hmac_sha256_8(const EmvCrypto::IccKey& key,
                                    const std::vector<uint8_t>& data) {
    unsigned char md[32];
    unsigned int  md_len = 0;

    if (!HMAC(EVP_sha256(),
              key.data(), static_cast<int>(key.size()),
              data.data(), static_cast<int>(data.size()),
              md, &md_len)) {
        throw std::runtime_error("HMAC-SHA256 failed");
    }

    EmvCrypto::ArqcBytes result;
    std::copy(md, md + 8, result.begin());
    return result;
}

} // anonymous namespace

// ─── EmvCrypto 구현 ──────────────────────────────────────────────────────────

std::vector<uint8_t> EmvCrypto::build_arqc_input(const TransactionData& td) {
    // CDOL1 순서: 9F02(6)||9F03(6)||9F1A(2)||95(5)||5F2A(2)||9A(3)||9C(1)||9F37(4)||82(2)||9F36(2)
    // 총 33 bytes
    std::vector<uint8_t> input;
    input.reserve(33);

    input.insert(input.end(), td.amount_auth.begin(),    td.amount_auth.end());     // 6
    input.insert(input.end(), td.amount_other.begin(),   td.amount_other.end());    // 6
    input.insert(input.end(), td.terminal_country.begin(), td.terminal_country.end()); // 2
    input.insert(input.end(), td.tvr.begin(),            td.tvr.end());             // 5
    input.insert(input.end(), td.currency_code.begin(),  td.currency_code.end());   // 2
    input.insert(input.end(), td.txn_date.begin(),       td.txn_date.end());        // 3
    input.push_back(td.txn_type);                                                   // 1
    input.insert(input.end(), td.un.begin(),             td.un.end());              // 4
    input.insert(input.end(), td.aip.begin(),            td.aip.end());             // 2
    input.insert(input.end(), td.atc.begin(),            td.atc.end());             // 2

    return input;  // 33 bytes
}

EmvCrypto::ArqcBytes EmvCrypto::generate_arqc(const IccKey& key, const TransactionData& td) {
    return hmac_sha256_8(key, build_arqc_input(td));
}

bool EmvCrypto::verify_arqc(const IccKey& key, const TransactionData& td,
                              const ArqcBytes& arqc) {
    return generate_arqc(key, td) == arqc;
}

EmvCrypto::ArpcBytes EmvCrypto::generate_arpc(const IccKey& key,
                                               const ArqcBytes& arqc, uint16_t arc) {
    // ARPC 입력: arqc(8) || arc(2)
    std::vector<uint8_t> input;
    input.reserve(10);
    input.insert(input.end(), arqc.begin(), arqc.end());
    input.push_back(static_cast<uint8_t>((arc >> 8) & 0xFF));
    input.push_back(static_cast<uint8_t>(arc & 0xFF));

    return hmac_sha256_8(key, input);
}

bool EmvCrypto::verify_arpc(const IccKey& key, const ArqcBytes& arqc,
                              uint16_t arc, const ArpcBytes& arpc) {
    return generate_arpc(key, arqc, arc) == arpc;
}

std::vector<uint8_t> EmvCrypto::build_field55(const TransactionData& td,
                                               const ArqcBytes& arqc) {
    TlvBuilder builder;

    // ARQC 값을 vector로 변환
    std::vector<uint8_t> arqc_vec(arqc.begin(), arqc.end());

    // CID: ARQC 요청 (0x80)
    builder
        .add(tags::AIP,          std::vector<uint8_t>(td.aip.begin(), td.aip.end()))
        .add(tags::TVR,          std::vector<uint8_t>(td.tvr.begin(), td.tvr.end()))
        .add(tags::TXN_DATE,     std::vector<uint8_t>(td.txn_date.begin(), td.txn_date.end()))
        .add(tags::TXN_TYPE,     td.txn_type)
        .add(tags::AMOUNT_AUTH,  std::vector<uint8_t>(td.amount_auth.begin(), td.amount_auth.end()))
        .add(tags::AMOUNT_OTHER, std::vector<uint8_t>(td.amount_other.begin(), td.amount_other.end()))
        .add(tags::TERMINAL_COUNTRY, std::vector<uint8_t>(td.terminal_country.begin(), td.terminal_country.end()))
        .add(tags::CURRENCY_CODE, std::vector<uint8_t>(td.currency_code.begin(), td.currency_code.end()))
        .add(tags::UN,           std::vector<uint8_t>(td.un.begin(), td.un.end()))
        .add(tags::ATC,          std::vector<uint8_t>(td.atc.begin(), td.atc.end()))
        .add(tags::AC,           arqc_vec)
        .add(tags::CID,          cid::ARQC);

    if (!td.iad.empty()) {
        builder.add(tags::IAD, td.iad);
    }

    return builder.build();
}

TransactionData EmvCrypto::parse_field55(const std::vector<uint8_t>& field55,
                                          ArqcBytes* arqc_out) {
    auto nodes = TlvParser::parse(field55);
    TransactionData td;

    auto copy_fixed = [&](TagId tag, auto& dest) {
        const TlvNode* n = find_tlv(nodes, tag);
        if (n && n->value.size() == dest.size()) {
            std::copy(n->value.begin(), n->value.end(), dest.begin());
        }
    };

    copy_fixed(tags::AIP,          td.aip);
    copy_fixed(tags::TVR,          td.tvr);
    copy_fixed(tags::TXN_DATE,     td.txn_date);
    copy_fixed(tags::AMOUNT_AUTH,  td.amount_auth);
    copy_fixed(tags::AMOUNT_OTHER, td.amount_other);
    copy_fixed(tags::TERMINAL_COUNTRY, td.terminal_country);
    copy_fixed(tags::CURRENCY_CODE, td.currency_code);
    copy_fixed(tags::UN,           td.un);
    copy_fixed(tags::ATC,          td.atc);

    if (const TlvNode* n = find_tlv(nodes, tags::TXN_TYPE)) {
        if (!n->value.empty()) td.txn_type = n->value[0];
    }

    if (const TlvNode* n = find_tlv(nodes, tags::IAD)) {
        td.iad = n->value;
    }

    if (arqc_out) {
        const TlvNode* n = find_tlv(nodes, tags::AC);
        if (n && n->value.size() == 8) {
            std::copy(n->value.begin(), n->value.end(), arqc_out->begin());
        }
    }

    return td;
}

std::vector<uint8_t> EmvCrypto::build_field55_response(const ArpcBytes& arpc, uint16_t arc) {
    // Tag 91: Issuer Authentication Data = ARPC(8) + ARC(2)
    std::vector<uint8_t> issuer_auth_data(arpc.begin(), arpc.end());
    issuer_auth_data.push_back(static_cast<uint8_t>((arc >> 8) & 0xFF));
    issuer_auth_data.push_back(static_cast<uint8_t>(arc & 0xFF));

    TlvBuilder builder;
    builder.add(tags::ISSUER_AUTH, issuer_auth_data);
    return builder.build();
}

EmvCrypto::IccKey EmvCrypto::test_icc_key() noexcept {
    return {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
            0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10};
}

} // namespace payment::emv
