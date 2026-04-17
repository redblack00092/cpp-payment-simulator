/**
 * @file socket_linux.cpp
 * @brief ISocket의 Linux TCP 구현체
 *
 * 포팅 가이드:
 *   - Windows : WinSock2의 WSASocket + WSAEWOULDBLOCK 처리로 교체
 *   - FreeRTOS: FreeRTOS+TCP의 FreeRTOS_socket + FreeRTOS_connect으로 교체
 *   인터페이스(ISocket)는 동일하므로 이 파일만 교체하면 됨.
 */

#include "os_abstraction/socket.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace payment::os {

// ─── Linux TCP 소켓 구현체 ───────────────────────────────────────────────────

class LinuxTcpSocket : public ISocket {
public:
    LinuxTcpSocket() = default;
    ~LinuxTcpSocket() override { close(); }

    SocketResult connect(const std::string& host, uint16_t port,
                         int timeout_ms) override {
        close();

        fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd_ < 0) return SocketResult::Error;

        // 주소 조회
        addrinfo hints{}, *res = nullptr;
        hints.ai_family   = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        std::string port_str = std::to_string(port);
        if (getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0) {
            ::close(fd_); fd_ = -1;
            return SocketResult::Error;
        }

        // Non-blocking connect + poll
        int flags = fcntl(fd_, F_GETFL, 0);
        fcntl(fd_, F_SETFL, flags | O_NONBLOCK);

        int ret = ::connect(fd_, res->ai_addr, res->ai_addrlen);
        freeaddrinfo(res);

        if (ret < 0 && errno != EINPROGRESS) {
            ::close(fd_); fd_ = -1;
            return SocketResult::Error;
        }

        if (ret != 0) {
            pollfd pfd{fd_, POLLOUT, 0};
            int pr = poll(&pfd, 1, timeout_ms);
            if (pr <= 0) {
                ::close(fd_); fd_ = -1;
                return pr == 0 ? SocketResult::Timeout : SocketResult::Error;
            }
            int so_err = 0;
            socklen_t len = sizeof(so_err);
            getsockopt(fd_, SOL_SOCKET, SO_ERROR, &so_err, &len);
            if (so_err != 0) {
                ::close(fd_); fd_ = -1;
                return SocketResult::Error;
            }
        }

        // 이후 I/O는 blocking
        fcntl(fd_, F_SETFL, flags & ~O_NONBLOCK);
        connected_ = true;
        return SocketResult::Ok;
    }

    void close() override {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
        connected_ = false;
    }

    bool is_connected() const noexcept override { return connected_ && fd_ >= 0; }

    SocketResult send_all(const uint8_t* data, int len) override {
        int total = 0;
        while (total < len) {
            int n = static_cast<int>(::send(fd_, data + total, len - total, MSG_NOSIGNAL));
            if (n <= 0) {
                connected_ = false;
                return SocketResult::Error;
            }
            total += n;
        }
        return SocketResult::Ok;
    }

    SocketResult recv_all(uint8_t* buf, int len, int timeout_ms) override {
        // SO_RCVTIMEO 설정
        timeval tv{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
        setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        int total = 0;
        while (total < len) {
            int n = static_cast<int>(::recv(fd_, buf + total, len - total, 0));
            if (n == 0) {
                connected_ = false;
                return SocketResult::Disconnected;
            }
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK) return SocketResult::Timeout;
                connected_ = false;
                return SocketResult::Error;
            }
            total += n;
        }
        return SocketResult::Ok;
    }

private:
    int  fd_        = -1;
    bool connected_ = false;
};

// ─── 팩토리 ──────────────────────────────────────────────────────────────────

std::unique_ptr<ISocket> make_tcp_socket() {
    return std::make_unique<LinuxTcpSocket>();
}

} // namespace payment::os
