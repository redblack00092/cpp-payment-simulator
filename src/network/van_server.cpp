#include "network/van_server.hpp"
#include "iso8583/message.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

namespace payment::network {

// ─── 내부 헬퍼 ────────────────────────────────────────────────────────────────
namespace {

/// SSL에서 정확히 len 바이트 읽기 (blocking)
bool ssl_read_all(SSL* ssl, uint8_t* buf, int len) {
    int total = 0;
    while (total < len) {
        int n = SSL_read(ssl, buf + total, len - total);
        if (n <= 0) return false;
        total += n;
    }
    return true;
}

/// SSL에서 2바이트 big-endian 길이 읽기 후 페이로드 읽기
bool recv_frame(SSL* ssl, std::vector<uint8_t>& out) {
    uint8_t hdr[2];
    if (!ssl_read_all(ssl, hdr, 2)) return false;

    int len = (static_cast<int>(hdr[0]) << 8) | hdr[1];
    if (len <= 0 || len > VanServer::MAX_MESSAGE_BYTES) return false;

    out.resize(len);
    return ssl_read_all(ssl, out.data(), len);
}

/// SSL로 2바이트 big-endian 길이 prefix + 페이로드 전송
bool send_frame(SSL* ssl, const std::vector<uint8_t>& data) {
    int len = static_cast<int>(data.size());
    uint8_t hdr[2] = {
        static_cast<uint8_t>((len >> 8) & 0xFF),
        static_cast<uint8_t>(len & 0xFF)
    };
    if (SSL_write(ssl, hdr, 2) <= 0) return false;
    if (SSL_write(ssl, data.data(), len) <= 0) return false;
    return true;
}

} // anonymous namespace

// ═══════════════════════════════════════════════════════════════════════════════
// VanServer 구현
// ═══════════════════════════════════════════════════════════════════════════════

VanServer::VanServer(pki::TlsContext ctx, uint16_t port)
    : ctx_(std::move(ctx)), port_(port) {
    // 기본 핸들러 설정
    handler_ = default_van_handler;
}

VanServer::~VanServer() {
    stop();
}

void VanServer::start() {
    if (running_.load()) return;

    // TCP 소켓 생성
    listen_fd_ = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd_ < 0) {
        throw pki::TlsError(std::string("socket() failed: ") + strerror(errno));
    }

    int opt = 1;
    setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(port_);
    addr.sin_addr.s_addr = INADDR_ANY;

    if (bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
        throw pki::TlsError(std::string("bind() failed: ") + strerror(errno));
    }

    // port=0이었을 때 OS 할당 포트 조회
    if (port_ == 0) {
        socklen_t len = sizeof(addr);
        getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&addr), &len);
        port_ = ntohs(addr.sin_port);
    }

    if (listen(listen_fd_, SOMAXCONN) < 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
        throw pki::TlsError(std::string("listen() failed: ") + strerror(errno));
    }

    running_.store(true);
    thread_ = std::thread(&VanServer::run, this);
}

void VanServer::stop() {
    if (!running_.load()) return;
    running_.store(false);

    // shutdown() → accept() 블록킹 즉시 해제 (WSL2/Linux에서 close()만으로는 불충분)
    if (listen_fd_ >= 0) {
        ::shutdown(listen_fd_, SHUT_RDWR);
        ::close(listen_fd_);
        listen_fd_ = -1;
    }

    if (thread_.joinable()) thread_.join();
    ready_.store(false);
}

bool VanServer::wait_ready(int timeout_ms) const noexcept {
    auto deadline = std::chrono::steady_clock::now()
                  + std::chrono::milliseconds(timeout_ms);
    while (!ready_.load()) {
        if (std::chrono::steady_clock::now() > deadline) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return true;
}

void VanServer::run() {
    ready_.store(true);

    while (running_.load()) {
        sockaddr_in client_addr{};
        socklen_t   addr_len = sizeof(client_addr);

        int client_fd = accept(listen_fd_,
                               reinterpret_cast<sockaddr*>(&client_addr),
                               &addr_len);
        if (client_fd < 0) {
            if (running_.load()) {
                // 실제 오류 (not shutdown)
                // 포트폴리오에서는 로그만 남기고 계속 동작
            }
            break;
        }

        conn_count_.fetch_add(1);
        handle_session(client_fd);
        ::close(client_fd);
    }
}

void VanServer::handle_session(int client_fd) {
    // 소켓 타임아웃 설정 (클라이언트 무응답 방지)
    timeval tv{30, 0};
    setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    // SSL 세션 생성
    SSL* ssl = SSL_new(ctx_.get());
    if (!ssl) {
        return;
    }
    SSL_set_fd(ssl, client_fd);

    // TLS 핸드셰이크 (CRL 체크 포함)
    int ret = SSL_accept(ssl);
    if (ret <= 0) {
        // 핸드셰이크 실패: 폐기 인증서, 잘못된 CA 체인 등
        // SSL_get_verify_result로 정확한 원인 확인 가능
        long verify_err = SSL_get_verify_result(ssl);
        (void)verify_err;  // 운영 환경에서는 로깅
        SSL_free(ssl);
        return;
    }

    // 메시지 처리 루프 (클라이언트가 닫을 때까지)
    std::vector<uint8_t> request;
    while (running_.load()) {
        if (!recv_frame(ssl, request)) break;

        // 핸들러 호출 (비즈니스 로직)
        auto response = handler_(request);

        if (!send_frame(ssl, response)) break;
    }

    // Quiet shutdown: close_notify 교환 없이 즉시 종료
    // TLS 1.3에서 bidirectional shutdown이 blocking되는 것을 방지
    SSL_set_quiet_shutdown(ssl, 1);
    SSL_shutdown(ssl);
    SSL_free(ssl);
}

// ─── 기본 VAN 핸들러 ──────────────────────────────────────────────────────────

std::vector<uint8_t> default_van_handler(const std::vector<uint8_t>& request) {
    using namespace payment::iso8583;

    try {
        // 요청 파싱
        Message req;
        req.deserialize(request.data(), static_cast<int>(request.size()));

        // MTI 응답 변환:
        //   0200(승인요청) → 0210(승인응답)  : index[2] '0' → '1'
        //   0420(취소요청) → 0430(취소응답)  : index[2] '2' → '3'
        //   0800(네트워크) → 0810(네트워크응) : index[2] '0' → '1'
        std::string resp_mti = req.mti();
        if (resp_mti.size() == 4 && resp_mti[3] == '0') {
            // xN x0 → xN (N+1)0 (index[2] 값에 1 더하기)
            resp_mti[2] = static_cast<char>(resp_mti[2] + 1);
        }

        Message resp(resp_mti);

        // 요청 필드 에코 (공통 필드)
        for (int f : {3, 4, 7, 11, 12, 13, 37, 41, 49}) {
            auto v = req.get_field(f);
            if (v) resp.set_field(f, *v);
        }

        // PAN 에코
        auto pan = req.get_field(2);
        if (pan) resp.set_pan(*pan);

        // 승인 코드 및 응답 코드
        resp.set_field(38, "APPR01");  // 승인번호
        resp.set_field(39, "00");      // 승인

        return resp.serialize();
    } catch (...) {
        // 파싱 실패 시 거절 응답
        Message resp(iso8583::mti::AUTH_RESP);
        resp.set_field(39, "96");  // System malfunction
        return resp.serialize();
    }
}

} // namespace payment::network
