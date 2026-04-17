#pragma once

#include "pki/tls_context.hpp"

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <thread>
#include <vector>

/**
 * @file van_server.hpp
 * @brief ISO 8583 over mTLS – VAN사 서버 구현
 *
 * 통신 프레임 포맷 (TPDU 스타일):
 *   [len_hi][len_lo] [ISO-8583 데이터...]
 *   2바이트 big-endian 길이 + 페이로드
 *
 * 기능:
 *   - OpenSSL 기반 mTLS – 클라이언트 인증서 강제 검증
 *   - CRL 기반 폐기 체크 (TlsContext에서 설정)
 *   - 메시지 핸들러 콜백으로 비즈니스 로직 분리
 *   - 백그라운드 스레드에서 accept 루프 동작
 */

namespace payment::network {

class VanServer {
public:
    static constexpr int MAX_MESSAGE_BYTES = 64 * 1024;  // 64 KB

    /**
     * 수신 메시지 핸들러 콜백
     * 입력: raw ISO 8583 bytes (길이 prefix 제외)
     * 출력: 응답 bytes (길이 prefix 제외)
     */
    using MessageHandler = std::function<
        std::vector<uint8_t>(const std::vector<uint8_t>&)
    >;

    /**
     * @param ctx   서버용 TlsContext (mTLS 설정 포함)
     * @param port  수신 포트 (0이면 OS가 자동 할당)
     */
    VanServer(pki::TlsContext ctx, uint16_t port = 0);
    ~VanServer();

    // 복사 금지
    VanServer(const VanServer&)            = delete;
    VanServer& operator=(const VanServer&) = delete;

    // ─── 설정 ─────────────────────────────────────────────────────────────────
    void set_handler(MessageHandler h) { handler_ = std::move(h); }

    // ─── 생명주기 ─────────────────────────────────────────────────────────────
    /**
     * 백그라운드 스레드에서 accept 루프 시작.
     * @throws TlsError 소켓 바인딩 실패 시
     */
    void start();

    /**
     * accept 루프 종료 신호 + 스레드 join.
     * 현재 처리 중인 연결이 있으면 완료 후 종료.
     */
    void stop();

    /**
     * 서버가 listen 상태가 될 때까지 대기 (테스트 동기화용).
     * @param timeout_ms  대기 최대 시간 (ms)
     * @return true if ready within timeout
     */
    bool wait_ready(int timeout_ms = 5000) const noexcept;

    /// 실제 수신 포트 (port=0으로 시작했을 때 OS 할당 포트 조회)
    uint16_t port() const noexcept { return port_; }

    /// 처리된 연결 수
    int connection_count() const noexcept { return conn_count_.load(); }

private:
    void run();
    void handle_session(int client_fd);

    pki::TlsContext       ctx_;
    uint16_t              port_;
    MessageHandler        handler_;
    int                   listen_fd_{-1};
    std::atomic<bool>     running_{false};
    std::atomic<bool>     ready_{false};
    std::atomic<int>      conn_count_{0};
    std::thread           thread_;
};

// ─── ISO 8583 기본 핸들러 (0200 → 0210, 0420 → 0430) ─────────────────────────
/// 기본 VAN 서버 핸들러 – 승인/취소 요청을 파싱하고 승인 응답 반환
std::vector<uint8_t> default_van_handler(const std::vector<uint8_t>& request);

} // namespace payment::network
