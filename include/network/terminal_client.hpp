#pragma once

#include "pki/tls_context.hpp"

#include <cstdint>
#include <openssl/ssl.h>
#include <string>
#include <vector>

/**
 * @file terminal_client.hpp
 * @brief ISO 8583 over mTLS – 결제 단말기 클라이언트 구현
 *
 * 통신 프레임 포맷: [len_hi][len_lo][ISO-8583 데이터...] (2바이트 big-endian 길이)
 *
 * 기능:
 *   - OpenSSL 기반 mTLS – 클라이언트 인증서 제시 + 서버 인증서 검증
 *   - 연결 실패 시 false 반환 (예외 아닌 에러 코드)
 *   - 서버의 CRL에 의해 폐기된 인증서로 접속 시 핸드셰이크 실패
 */

namespace payment::network {

class TerminalClient {
public:
    static constexpr int DEFAULT_CONNECT_TIMEOUT_MS = 5000;
    static constexpr int DEFAULT_IO_TIMEOUT_MS      = 10000;

    /**
     * @param ctx  클라이언트용 TlsContext (단말기 인증서 포함)
     */
    explicit TerminalClient(pki::TlsContext ctx);
    ~TerminalClient();

    // 복사 금지
    TerminalClient(const TerminalClient&)            = delete;
    TerminalClient& operator=(const TerminalClient&) = delete;

    // ─── 연결 ─────────────────────────────────────────────────────────────────
    /**
     * VAN 서버에 mTLS 연결.
     * TLS 핸드셰이크 실패(폐기 인증서, 잘못된 CA 등)는 false 반환.
     *
     * @param host        서버 주소 (hostname 또는 IP)
     * @param port        서버 포트
     * @param timeout_ms  연결 타임아웃 (ms)
     * @return true if connected and handshake succeeded
     */
    bool connect(const std::string& host, uint16_t port,
                 int timeout_ms = DEFAULT_CONNECT_TIMEOUT_MS);

    void disconnect();
    bool is_connected() const noexcept;

    // ─── 메시지 송수신 ────────────────────────────────────────────────────────
    /**
     * ISO 8583 요청 전송 후 응답 수신.
     * 2바이트 길이 prefix 자동 추가/제거.
     *
     * @param request     raw ISO 8583 bytes (길이 prefix 미포함)
     * @param timeout_ms  수신 타임아웃 (ms)
     * @return 응답 bytes (길이 prefix 미포함)
     * @throws pki::TlsError I/O 실패 시
     */
    std::vector<uint8_t> send_recv(const std::vector<uint8_t>& request,
                                    int timeout_ms = DEFAULT_IO_TIMEOUT_MS);

    // ─── 상태 조회 ────────────────────────────────────────────────────────────
    /// 마지막 오류 메시지 (연결 실패 원인 등)
    const std::string& last_error() const noexcept { return last_error_; }

    /// 피어 인증서 Subject CN 반환 (연결된 경우)
    std::string peer_cn() const noexcept;

private:
    bool send_frame(const uint8_t* data, int len);
    bool recv_frame(std::vector<uint8_t>& out, int timeout_ms);
    bool set_nonblocking(bool nonblocking);

    pki::TlsContext ctx_;
    SSL*            ssl_{nullptr};
    int             fd_{-1};
    std::string     last_error_;
};

} // namespace payment::network
