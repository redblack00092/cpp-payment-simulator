#include "os_abstraction/socket.hpp"
#include "os_abstraction/thread.hpp"
#include "os_abstraction/timer.hpp"

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace payment::os;

// ─── 테스트용 에코 서버 유틸 ─────────────────────────────────────────────────

/// 단순 TCP 에코 서버: 연결 수락 → 수신 데이터를 그대로 송신 후 연결 종료
class EchoServer {
public:
    EchoServer() {
        server_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        int opt = 1;
        setsockopt(server_fd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

        sockaddr_in addr{};
        addr.sin_family      = AF_INET;
        addr.sin_port        = 0;          // OS 자동 할당
        addr.sin_addr.s_addr = INADDR_ANY;
        bind(server_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));

        socklen_t len = sizeof(addr);
        getsockname(server_fd_, reinterpret_cast<sockaddr*>(&addr), &len);
        port_ = ntohs(addr.sin_port);

        ::listen(server_fd_, 1);

        thread_ = std::thread([this] {
            int client = ::accept(server_fd_, nullptr, nullptr);
            if (client < 0) return;
            uint8_t buf[256];
            int n = static_cast<int>(::recv(client, buf, sizeof(buf), 0));
            if (n > 0) ::send(client, buf, n, MSG_NOSIGNAL);
            ::close(client);
        });
    }

    ~EchoServer() {
        ::shutdown(server_fd_, SHUT_RDWR);
        ::close(server_fd_);
        if (thread_.joinable()) thread_.join();
    }

    uint16_t port() const { return port_; }

private:
    int         server_fd_ = -1;
    uint16_t    port_      = 0;
    std::thread thread_;
};

// ═══════════════════════════════════════════════════════════════════════════════
// ISocket / LinuxTcpSocket 테스트
// ═══════════════════════════════════════════════════════════════════════════════

TEST(LinuxSocket, ConnectSendRecv) {
    EchoServer echo;

    auto sock = make_tcp_socket();
    ASSERT_EQ(sock->connect("127.0.0.1", echo.port(), 2000), SocketResult::Ok);
    EXPECT_TRUE(sock->is_connected());

    std::vector<uint8_t> payload = {0xDE, 0xAD, 0xBE, 0xEF};
    EXPECT_EQ(sock->send_all(payload), SocketResult::Ok);

    std::vector<uint8_t> buf(payload.size());
    EXPECT_EQ(sock->recv_all(buf.data(), static_cast<int>(buf.size()), 2000),
              SocketResult::Ok);
    EXPECT_EQ(buf, payload);

    sock->close();
    EXPECT_FALSE(sock->is_connected());
}

TEST(LinuxSocket, ConnectTimeout) {
    // 수신 대기 포트 없음 → 타임아웃 또는 즉시 거절
    auto sock = make_tcp_socket();
    // port 1 은 일반적으로 닫혀 있어 즉시 Connection refused 반환
    auto result = sock->connect("127.0.0.1", 1, 500);
    EXPECT_NE(result, SocketResult::Ok);
}

TEST(LinuxSocket, RecvTimeout) {
    // 서버가 데이터를 보내지 않으면 recv_all이 Timeout 반환
    int server_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_port        = 0;
    addr.sin_addr.s_addr = INADDR_ANY;
    ::bind(server_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    socklen_t len = sizeof(addr);
    getsockname(server_fd, reinterpret_cast<sockaddr*>(&addr), &len);
    uint16_t port = ntohs(addr.sin_port);
    ::listen(server_fd, 1);

    // 서버가 연결만 수락하고 데이터는 안 보냄
    std::thread srv([server_fd] {
        int c = ::accept(server_fd, nullptr, nullptr);
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
        ::close(c);
    });

    auto sock = make_tcp_socket();
    ASSERT_EQ(sock->connect("127.0.0.1", port, 2000), SocketResult::Ok);

    uint8_t buf[4];
    auto result = sock->recv_all(buf, 4, 200);  // 200ms 타임아웃
    EXPECT_EQ(result, SocketResult::Timeout);

    sock->close();
    ::shutdown(server_fd, SHUT_RDWR);
    ::close(server_fd);
    srv.join();
}

// ═══════════════════════════════════════════════════════════════════════════════
// IThread / LinuxThread 테스트
// ═══════════════════════════════════════════════════════════════════════════════

TEST(LinuxThread, StartAndJoin) {
    std::atomic<int> counter{0};
    auto t = make_thread();

    EXPECT_TRUE(t->start("test", 0, [&counter] {
        counter.fetch_add(1);
    }));
    t->join();
    EXPECT_EQ(counter.load(), 1);
    EXPECT_FALSE(t->joinable());
}

TEST(LinuxThread, StartTwiceFails) {
    std::atomic<bool> running{true};
    auto t = make_thread();
    t->start("t1", 0, [&running] {
        while (running.load())
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
    });
    EXPECT_FALSE(t->start("t2", 0, [] {}));  // 이미 실행 중
    running.store(false);
    t->join();
}

TEST(LinuxThread, Detach) {
    std::atomic<bool> ran{false};
    auto t = make_thread();
    t->start("det", 0, [&ran] { ran.store(true); });
    t->detach();
    EXPECT_FALSE(t->joinable());
    // detach 후 실행이 완료될 때까지 잠시 대기
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    EXPECT_TRUE(ran.load());
}

// ═══════════════════════════════════════════════════════════════════════════════
// IMutex / LinuxMutex 테스트
// ═══════════════════════════════════════════════════════════════════════════════

TEST(LinuxMutex, LockUnlock) {
    auto m = make_mutex();
    EXPECT_TRUE(m->try_lock());
    m->unlock();
    m->lock();
    EXPECT_FALSE(m->try_lock());  // 이미 잠긴 상태 (recursive 아님)
    m->unlock();
}

TEST(LinuxMutex, ProtectsSharedData) {
    auto m = make_mutex();
    int counter = 0;
    constexpr int ITERATIONS = 10000;

    auto worker = [&] {
        for (int i = 0; i < ITERATIONS; ++i) {
            m->lock();
            ++counter;
            m->unlock();
        }
    };

    std::thread t1(worker), t2(worker);
    t1.join(); t2.join();
    EXPECT_EQ(counter, ITERATIONS * 2);
}

// ═══════════════════════════════════════════════════════════════════════════════
// ISemaphore / LinuxSemaphore 테스트
// ═══════════════════════════════════════════════════════════════════════════════

TEST(LinuxSemaphore, GiveBeforeTake) {
    auto sem = make_semaphore(0);
    sem->give();
    EXPECT_TRUE(sem->take(0));   // 이미 신호 있음 → 즉시 반환
    EXPECT_FALSE(sem->take(0));  // 이제 없음 → 타임아웃
}

TEST(LinuxSemaphore, InitialCount) {
    auto sem = make_semaphore(2);
    EXPECT_TRUE(sem->take(0));
    EXPECT_TRUE(sem->take(0));
    EXPECT_FALSE(sem->take(0));
}

TEST(LinuxSemaphore, CrossThreadSignal) {
    auto sem = make_semaphore(0);
    std::atomic<bool> signaled{false};

    std::thread producer([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        signaled.store(true);
        sem->give();
    });

    EXPECT_TRUE(sem->take(500));  // 500ms 내에 신호 수신
    EXPECT_TRUE(signaled.load());
    producer.join();
}

TEST(LinuxSemaphore, TakeTimeout) {
    auto sem = make_semaphore(0);
    auto start = std::chrono::steady_clock::now();
    EXPECT_FALSE(sem->take(100));
    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start).count();
    EXPECT_GE(elapsed, 80);   // 최소 80ms 대기했어야 함
    EXPECT_LT(elapsed, 500);  // 500ms 이내에 반환
}

// ═══════════════════════════════════════════════════════════════════════════════
// ITimer / LinuxTimer 테스트
// ═══════════════════════════════════════════════════════════════════════════════

TEST(LinuxTimer, OnceFiresOnce) {
    auto timer = make_timer();
    std::atomic<int> count{0};

    timer->start_once(50, [&count] { count.fetch_add(1); });
    EXPECT_TRUE(timer->is_running());

    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    EXPECT_EQ(count.load(), 1);
    EXPECT_FALSE(timer->is_running());
}

TEST(LinuxTimer, PeriodicFiresMultipleTimes) {
    auto timer = make_timer();
    std::atomic<int> count{0};

    timer->start_periodic(50, [&count] { count.fetch_add(1); });
    std::this_thread::sleep_for(std::chrono::milliseconds(220));
    timer->stop();

    // 50ms 간격으로 약 4회 발생 (타이밍 여유 고려 3~5회)
    EXPECT_GE(count.load(), 3);
    EXPECT_LE(count.load(), 6);
    EXPECT_FALSE(timer->is_running());
}

TEST(LinuxTimer, StopBeforeFire) {
    auto timer = make_timer();
    std::atomic<int> count{0};

    timer->start_once(500, [&count] { count.fetch_add(1); });
    timer->stop();  // 발화 전에 즉시 중단

    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    EXPECT_EQ(count.load(), 0);
}

TEST(LinuxTimer, Stopwatch) {
    Stopwatch sw;
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    int elapsed = sw.elapsed_ms();
    EXPECT_GE(elapsed, 80);
    EXPECT_LT(elapsed, 300);

    sw.reset();
    EXPECT_LT(sw.elapsed_ms(), 50);
}
