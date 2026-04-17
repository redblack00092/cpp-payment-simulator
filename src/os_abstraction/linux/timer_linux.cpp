/**
 * @file timer_linux.cpp
 * @brief ITimer의 Linux 구현체 (std::thread 기반 소프트웨어 타이머)
 *
 * 포팅 가이드:
 *   - Windows : SetTimer / CreateWaitableTimer로 교체
 *   - FreeRTOS: xTimerCreate / xTimerStart로 교체
 *   인터페이스는 동일하므로 이 파일만 교체하면 됨.
 */

#include "os_abstraction/timer.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>

namespace payment::os {

// ─── LinuxTimer ──────────────────────────────────────────────────────────────

class LinuxTimer : public ITimer {
public:
    ~LinuxTimer() override { stop(); }

    void start_once(int delay_ms, TimerCallback cb) override {
        stop();
        running_.store(true);
        thread_ = std::thread([this, delay_ms, cb = std::move(cb)] {
            std::unique_lock<std::mutex> lk(mutex_);
            bool fired = !cv_.wait_for(lk,
                                       std::chrono::milliseconds(delay_ms),
                                       [this] { return !running_.load(); });
            if (fired) cb();
            running_.store(false);
        });
    }

    void start_periodic(int interval_ms, TimerCallback cb) override {
        stop();
        running_.store(true);
        thread_ = std::thread([this, interval_ms, cb = std::move(cb)] {
            while (running_.load()) {
                std::unique_lock<std::mutex> lk(mutex_);
                bool stopped = cv_.wait_for(lk,
                                            std::chrono::milliseconds(interval_ms),
                                            [this] { return !running_.load(); });
                if (stopped) break;
                cb();
            }
        });
    }

    void stop() override {
        {
            std::lock_guard<std::mutex> lk(mutex_);
            running_.store(false);
        }
        cv_.notify_all();
        if (thread_.joinable()) thread_.join();
    }

    bool is_running() const noexcept override { return running_.load(); }

private:
    std::atomic<bool>       running_{false};
    std::thread             thread_;
    std::mutex              mutex_;
    std::condition_variable cv_;
};

// ─── 팩토리 ──────────────────────────────────────────────────────────────────

std::unique_ptr<ITimer> make_timer() {
    return std::make_unique<LinuxTimer>();
}

} // namespace payment::os
