#pragma once

#include <chrono>
#include <functional>
#include <memory>

/**
 * @file timer.hpp
 * @brief 타이머 추상화 인터페이스
 *
 * 결제 단말기에서 필요한 타이머:
 *   - 응답 대기 타임아웃 (보통 30초)
 *   - Sign-On 주기 (보통 24시간)
 *   - 연결 keepalive
 */

namespace payment::os {

using TimerCallback = std::function<void()>;

class ITimer {
public:
    virtual ~ITimer() = default;

    /**
     * 단발성 타이머 시작.
     * @param delay_ms  만료까지 대기 시간 (ms)
     * @param cb        만료 시 호출될 콜백
     */
    virtual void start_once(int delay_ms, TimerCallback cb) = 0;

    /**
     * 반복 타이머 시작.
     * @param interval_ms 반복 주기 (ms)
     * @param cb          매 주기마다 호출될 콜백
     */
    virtual void start_periodic(int interval_ms, TimerCallback cb) = 0;

    virtual void stop() = 0;
    virtual bool is_running() const noexcept = 0;
};

/// 경과 시간 측정용 스톱워치 (구현 불필요 수준의 간단한 RAII)
class Stopwatch {
public:
    Stopwatch() : start_(std::chrono::steady_clock::now()) {}

    int elapsed_ms() const {
        auto now = std::chrono::steady_clock::now();
        return static_cast<int>(
            std::chrono::duration_cast<std::chrono::milliseconds>(now - start_).count());
    }

    void reset() { start_ = std::chrono::steady_clock::now(); }

private:
    std::chrono::steady_clock::time_point start_;
};

std::unique_ptr<ITimer> make_timer();

} // namespace payment::os
