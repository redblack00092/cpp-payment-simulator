#include "network/terminal_client.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace payment::network {

// ─── 내부 헬퍼 ────────────────────────────────────────────────────────────────
namespace {

std::string collect_openssl_errors() {
    std::string result;
    unsigned long err;
    while ((err = ERR_get_error()) != 0) {
        char buf[256];
        ERR_error_string_n(err, buf, sizeof(buf));
        if (!result.empty()) result += " | ";
        result += buf;
    }
    return result.empty() ? "unknown TLS error" : result;
}

std::string verify_error_to_string(long verify_result) {
    return X509_verify_cert_error_string(verify_result);
}

} // anonymous namespace

// ═══════════════════════════════════════════════════════════════════════════════
// TerminalClient 구현
// ═══════════════════════════════════════════════════════════════════════════════

TerminalClient::TerminalClient(pki::TlsContext ctx)
    : ctx_(std::move(ctx)) {}

TerminalClient::~TerminalClient() {
    disconnect();
}

bool TerminalClient::set_nonblocking(bool nonblocking) {
    int flags = fcntl(fd_, F_GETFL, 0);
    if (flags < 0) return false;
    if (nonblocking) flags |= O_NONBLOCK;
    else             flags &= ~O_NONBLOCK;
    return fcntl(fd_, F_SETFL, flags) == 0;
}

bool TerminalClient::connect(const std::string& host, uint16_t port, int timeout_ms) {
    disconnect();

    // ── 소켓 생성 ────────────────────────────────────────────────────────────
    fd_ = socket(AF_INET, SOCK_STREAM, 0);
    if (fd_ < 0) {
        last_error_ = std::string("socket() failed: ") + strerror(errno);
        return false;
    }

    // ── 주소 조회 ─────────────────────────────────────────────────────────────
    addrinfo hints{}, *res = nullptr;
    hints.ai_family   = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    std::string port_str = std::to_string(port);

    int gai_err = getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res);
    if (gai_err != 0) {
        last_error_ = std::string("getaddrinfo failed: ") + gai_strerror(gai_err);
        ::close(fd_); fd_ = -1;
        return false;
    }

    // ── Non-blocking connect + poll (timeout 지원) ─────────────────────────
    set_nonblocking(true);

    int conn_ret = ::connect(fd_, res->ai_addr, res->ai_addrlen);
    freeaddrinfo(res);

    if (conn_ret < 0 && errno != EINPROGRESS) {
        last_error_ = std::string("connect() failed: ") + strerror(errno);
        ::close(fd_); fd_ = -1;
        return false;
    }

    if (conn_ret != 0) {
        // EINPROGRESS: poll for completion
        pollfd pfd{fd_, POLLOUT, 0};
        int poll_ret = poll(&pfd, 1, timeout_ms);
        if (poll_ret <= 0) {
            last_error_ = (poll_ret == 0) ? "connect timeout" : "poll() failed";
            ::close(fd_); fd_ = -1;
            return false;
        }
        int so_err = 0;
        socklen_t len = sizeof(so_err);
        getsockopt(fd_, SOL_SOCKET, SO_ERROR, &so_err, &len);
        if (so_err != 0) {
            last_error_ = std::string("connect failed: ") + strerror(so_err);
            ::close(fd_); fd_ = -1;
            return false;
        }
    }

    set_nonblocking(false);  // 이후 I/O는 blocking

    // ── TLS 핸드셰이크 ────────────────────────────────────────────────────────
    ssl_ = SSL_new(ctx_.get());
    if (!ssl_) {
        last_error_ = "SSL_new failed";
        ::close(fd_); fd_ = -1;
        return false;
    }

    SSL_set_fd(ssl_, fd_);

    // SNI 및 호스트명 검증
    // IP 주소로 직접 연결하는 경우 hostname 검증 우회 (테스트/내부망 용도)
    // 운영 환경에서는 FQDN 사용 권장
    bool is_ip = !host.empty() && (std::isdigit(static_cast<unsigned char>(host[0]))
                                    || host == "localhost");
    if (!is_ip) {
        SSL_set_tlsext_host_name(ssl_, host.c_str());  // SNI
        SSL_set1_host(ssl_, host.c_str());             // Hostname check
    } else {
        SSL_set_tlsext_host_name(ssl_, host.c_str());  // SNI만 (hostname check 제외)
    }

    // SSL 핸드셰이크 타임아웃 (blocking socket의 무한 대기 방지)
    {
        timeval tv{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
        setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }

    int ret = SSL_connect(ssl_);

    // 핸드셰이크 후 타임아웃 해제 (send_recv()에서 별도 설정)
    {
        timeval tv{0, 0};
        setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd_, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }

    if (ret <= 0) {
        int ssl_err = SSL_get_error(ssl_, ret);
        long verify_result = SSL_get_verify_result(ssl_);

        if (verify_result != X509_V_OK) {
            last_error_ = std::string("Certificate verification failed: ")
                        + verify_error_to_string(verify_result);
        } else {
            last_error_ = std::string("TLS handshake failed (ssl_err=")
                        + std::to_string(ssl_err) + "): "
                        + collect_openssl_errors();
        }
        SSL_free(ssl_); ssl_ = nullptr;
        ::close(fd_); fd_ = -1;
        return false;
    }

    last_error_.clear();
    return true;
}

void TerminalClient::disconnect() {
    if (ssl_) {
        // Quiet shutdown: 서버가 close_notify를 기다리지 않도록
        SSL_set_quiet_shutdown(ssl_, 1);
        SSL_shutdown(ssl_);
        SSL_free(ssl_);
        ssl_ = nullptr;
    }
    if (fd_ >= 0) {
        ::close(fd_);
        fd_ = -1;
    }
}

bool TerminalClient::is_connected() const noexcept {
    return ssl_ != nullptr && fd_ >= 0;
}

std::string TerminalClient::peer_cn() const noexcept {
    if (!ssl_) return "";
    X509* cert = SSL_get_peer_certificate(ssl_);
    if (!cert) return "";
    X509_NAME* subj = X509_get_subject_name(cert);
    char buf[256] = {};
    X509_NAME_get_text_by_NID(subj, NID_commonName, buf, sizeof(buf));
    X509_free(cert);
    return buf;
}

// ─── 프레임 송수신 ────────────────────────────────────────────────────────────

bool TerminalClient::send_frame(const uint8_t* data, int len) {
    // 2바이트 big-endian 길이 prefix
    uint8_t hdr[2] = {
        static_cast<uint8_t>((len >> 8) & 0xFF),
        static_cast<uint8_t>(len & 0xFF)
    };
    if (SSL_write(ssl_, hdr, 2) <= 0) {
        last_error_ = "SSL_write(header) failed: " + collect_openssl_errors();
        return false;
    }
    if (SSL_write(ssl_, data, len) <= 0) {
        last_error_ = "SSL_write(payload) failed: " + collect_openssl_errors();
        return false;
    }
    return true;
}

bool TerminalClient::recv_frame(std::vector<uint8_t>& out, int timeout_ms) {
    // 수신 타임아웃 설정
    timeval tv;
    tv.tv_sec  = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    // 길이 헤더 읽기 (2 bytes)
    uint8_t hdr[2];
    int n = SSL_read(ssl_, hdr, 2);
    if (n <= 0) {
        last_error_ = "SSL_read(header) failed: " + collect_openssl_errors();
        return false;
    }

    int len = (static_cast<int>(hdr[0]) << 8) | hdr[1];
    if (len <= 0 || len > 65535) {
        last_error_ = "Invalid frame length: " + std::to_string(len);
        return false;
    }

    // 페이로드 읽기
    out.resize(len);
    int total = 0;
    while (total < len) {
        n = SSL_read(ssl_, out.data() + total, len - total);
        if (n <= 0) {
            last_error_ = "SSL_read(payload) failed: " + collect_openssl_errors();
            return false;
        }
        total += n;
    }
    return true;
}

std::vector<uint8_t> TerminalClient::send_recv(const std::vector<uint8_t>& request,
                                                 int timeout_ms) {
    if (!is_connected()) {
        throw pki::TlsError("Not connected");
    }

    if (!send_frame(request.data(), static_cast<int>(request.size()))) {
        throw pki::TlsError("Send failed: " + last_error_);
    }

    std::vector<uint8_t> response;
    if (!recv_frame(response, timeout_ms)) {
        throw pki::TlsError("Receive failed: " + last_error_);
    }

    return response;
}

} // namespace payment::network
