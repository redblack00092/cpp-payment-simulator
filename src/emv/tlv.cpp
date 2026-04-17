#include "emv/tlv.hpp"

#include <algorithm>
#include <iomanip>
#include <sstream>

namespace payment::emv {

// ─── 태그 유틸리티 ────────────────────────────────────────────────────────────

int tag_byte_count(TagId tag) noexcept {
    // 첫 번째 바이트의 하위 5비트가 모두 1이면 multi-byte tag
    if ((tag & 0xFF00) != 0) return 2;
    return 1;
}

bool tag_is_constructed(TagId tag) noexcept {
    // 첫 번째 바이트의 bit5 (0x20)가 1이면 constructed
    uint8_t first_byte = (tag_byte_count(tag) == 2)
                         ? static_cast<uint8_t>((tag >> 8) & 0xFF)
                         : static_cast<uint8_t>(tag & 0xFF);
    return (first_byte & 0x20) != 0;
}

// ─── TlvNode ─────────────────────────────────────────────────────────────────

const TlvNode* TlvNode::find(TagId target) const noexcept {
    if (tag == target) return this;
    for (const auto& child : children) {
        if (const TlvNode* found = child.find(target)) return found;
    }
    return nullptr;
}

std::string TlvNode::value_hex() const {
    std::ostringstream oss;
    oss << std::hex << std::uppercase << std::setfill('0');
    for (uint8_t b : value) oss << std::setw(2) << static_cast<int>(b);
    return oss.str();
}

const TlvNode* find_tlv(const std::vector<TlvNode>& nodes, TagId target) noexcept {
    for (const auto& node : nodes) {
        if (const TlvNode* found = node.find(target)) return found;
    }
    return nullptr;
}

// ─── TlvParser ───────────────────────────────────────────────────────────────

namespace {

/// 단일 태그 읽기. 읽은 바이트 수를 consumed에 저장.
TagId parse_tag(const uint8_t* data, size_t len, size_t& consumed) {
    if (len == 0) throw TlvError("Truncated tag");

    uint8_t first = data[0];
    consumed = 1;

    if ((first & 0x1F) != 0x1F) {
        // 1바이트 태그
        return static_cast<TagId>(first);
    }

    // 2바이트 태그 (bits4-0 == 0x1F)
    if (len < 2) throw TlvError("Truncated multi-byte tag");
    if (data[1] & 0x80) throw TlvError("3+ byte tags not supported");
    consumed = 2;
    return (static_cast<TagId>(first) << 8) | data[1];
}

/// 단일 길이 필드 읽기. 읽은 바이트 수를 consumed에 저장.
size_t parse_length(const uint8_t* data, size_t len, size_t& consumed) {
    if (len == 0) throw TlvError("Truncated length");

    uint8_t first = data[0];
    if (first < 0x80) {
        // Short form
        consumed = 1;
        return first;
    }

    // Long form: 0x8n → n bytes follow
    size_t n = first & 0x7F;
    if (n == 0 || n > 4) throw TlvError("Invalid long-form length");
    if (len < 1 + n) throw TlvError("Truncated long-form length");

    size_t result = 0;
    for (size_t i = 0; i < n; ++i) {
        result = (result << 8) | data[1 + i];
    }
    consumed = 1 + n;
    return result;
}

std::vector<TlvNode> parse_impl(const uint8_t* data, size_t len) {
    std::vector<TlvNode> result;
    size_t pos = 0;

    while (pos < len) {
        // 패딩 바이트(0x00, 0xFF) 스킵
        if (data[pos] == 0x00 || data[pos] == 0xFF) {
            ++pos;
            continue;
        }

        size_t tag_consumed = 0;
        TagId tag = parse_tag(data + pos, len - pos, tag_consumed);
        pos += tag_consumed;

        size_t len_consumed = 0;
        size_t vlen = parse_length(data + pos, len - pos, len_consumed);
        pos += len_consumed;

        if (pos + vlen > len) throw TlvError("Value length exceeds buffer");

        TlvNode node;
        node.tag = tag;
        node.value.assign(data + pos, data + pos + vlen);

        if (tag_is_constructed(tag)) {
            node.children = parse_impl(data + pos, vlen);
        }
        pos += vlen;
        result.push_back(std::move(node));
    }

    return result;
}

} // anonymous namespace

std::vector<TlvNode> TlvParser::parse(const uint8_t* data, size_t len) {
    return parse_impl(data, len);
}

std::vector<TlvNode> TlvParser::parse(const std::vector<uint8_t>& data) {
    return parse_impl(data.data(), data.size());
}

// ─── TlvBuilder ──────────────────────────────────────────────────────────────

namespace {

void encode_tag(TagId tag, std::vector<uint8_t>& out) {
    if (tag_byte_count(tag) == 2) {
        out.push_back(static_cast<uint8_t>((tag >> 8) & 0xFF));
        out.push_back(static_cast<uint8_t>(tag & 0xFF));
    } else {
        out.push_back(static_cast<uint8_t>(tag & 0xFF));
    }
}

void encode_length(size_t len, std::vector<uint8_t>& out) {
    if (len < 0x80) {
        out.push_back(static_cast<uint8_t>(len));
    } else if (len <= 0xFF) {
        out.push_back(0x81);
        out.push_back(static_cast<uint8_t>(len));
    } else if (len <= 0xFFFF) {
        out.push_back(0x82);
        out.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
        out.push_back(static_cast<uint8_t>(len & 0xFF));
    } else {
        throw TlvError("Length too large for TLV encoding");
    }
}

} // anonymous namespace

std::vector<uint8_t> TlvBuilder::pack_one(const TlvNode& node) {
    std::vector<uint8_t> out;
    encode_tag(node.tag, out);

    if (node.is_constructed() && !node.children.empty()) {
        auto inner = pack(node.children);
        encode_length(inner.size(), out);
        out.insert(out.end(), inner.begin(), inner.end());
    } else {
        encode_length(node.value.size(), out);
        out.insert(out.end(), node.value.begin(), node.value.end());
    }
    return out;
}

std::vector<uint8_t> TlvBuilder::pack(const std::vector<TlvNode>& nodes) {
    std::vector<uint8_t> out;
    for (const auto& node : nodes) {
        auto encoded = pack_one(node);
        out.insert(out.end(), encoded.begin(), encoded.end());
    }
    return out;
}

TlvBuilder& TlvBuilder::add(TagId tag, std::vector<uint8_t> value) {
    TlvNode node;
    node.tag   = tag;
    node.value = std::move(value);
    nodes_.push_back(std::move(node));
    return *this;
}

TlvBuilder& TlvBuilder::add(TagId tag, uint8_t value) {
    return add(tag, std::vector<uint8_t>{value});
}

TlvBuilder& TlvBuilder::add(TagId tag, uint16_t value) {
    return add(tag, std::vector<uint8_t>{
        static_cast<uint8_t>((value >> 8) & 0xFF),
        static_cast<uint8_t>(value & 0xFF)
    });
}

TlvBuilder& TlvBuilder::add_constructed(TagId tag, const std::vector<TlvNode>& children) {
    TlvNode node;
    node.tag      = tag;
    node.children = children;
    // value는 비워둠 - pack_one()에서 children으로부터 생성
    nodes_.push_back(std::move(node));
    return *this;
}

std::vector<uint8_t> TlvBuilder::build() const {
    return pack(nodes_);
}

// ─── AidSelector ─────────────────────────────────────────────────────────────

void AidSelector::add_supported(std::vector<uint8_t> aid) {
    supported_.push_back(std::move(aid));
}

std::optional<AppInfo> AidSelector::select(const std::vector<AppInfo>& card_apps) const {
    // priority 오름차순 정렬 후 매칭 검사
    // priority == 0은 정렬 시 뒤로
    std::vector<const AppInfo*> candidates;
    for (const auto& app : card_apps) {
        for (const auto& sup : supported_) {
            // Partial AID match: app.aid가 sup으로 시작하거나 완전 일치
            if (app.aid.size() >= sup.size() &&
                std::equal(sup.begin(), sup.end(), app.aid.begin())) {
                candidates.push_back(&app);
                break;
            }
        }
    }

    if (candidates.empty()) return std::nullopt;

    // priority 낮을수록 우선 (0은 없음 → 맨 뒤)
    std::sort(candidates.begin(), candidates.end(),
              [](const AppInfo* a, const AppInfo* b) {
                  uint8_t pa = a->priority == 0 ? 0xFF : a->priority;
                  uint8_t pb = b->priority == 0 ? 0xFF : b->priority;
                  return pa < pb;
              });

    return *candidates.front();
}

std::vector<uint8_t> AidSelector::visa_credit_aid() {
    return {0xA0, 0x00, 0x00, 0x00, 0x03, 0x10, 0x10};
}

std::vector<uint8_t> AidSelector::mastercard_aid() {
    return {0xA0, 0x00, 0x00, 0x00, 0x04, 0x10, 0x10};
}

} // namespace payment::emv
