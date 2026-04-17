#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

/**
 * @file socket.hpp
 * @brief 소켓 추상화 인터페이스
 *
 * 이 인터페이스를 통해 Linux/Windows/RTOS 구현체를 교체 가능.
 *
 * 구현체:
 *   - LinuxTcpSocket  (src/os_abstraction/linux/socket_linux.cpp)
 *   - [WinSock2 구현체] – TODO
 *   - [FreeRTOS+TCP 구현체] – TODO
 */

namespace payment::os {

enum class SocketResult : int {
    Ok          =  0,
    Timeout     = -1,
    Disconnected= -2,
    Error       = -3,
};

class ISocket {
public:
    virtual ~ISocket() = default;

    virtual SocketResult connect(const std::string& host, uint16_t port,
                                 int timeout_ms = 5000) = 0;
    virtual void         close() = 0;
    virtual bool         is_connected() const noexcept = 0;

    /**
     * 지정한 바이트 수를 정확히 전송.
     * @return Ok or Error
     */
    virtual SocketResult send_all(const uint8_t* data, int len) = 0;

    /**
     * 지정한 바이트 수를 정확히 수신 (blocking, with timeout).
     * @return Ok, Timeout, Disconnected, or Error
     */
    virtual SocketResult recv_all(uint8_t* buf, int len, int timeout_ms = 10000) = 0;

    // ─── 헬퍼 ──────────────────────────────────────────────────────────────
    SocketResult send_all(const std::vector<uint8_t>& data) {
        return send_all(data.data(), static_cast<int>(data.size()));
    }
};

/// 팩토리: 플랫폼별 구현체 생성
/// (mTLS 연동은 TlsSocket으로 래핑)
std::unique_ptr<ISocket> make_tcp_socket();

} // namespace payment::os
