/**
 * @file thread_linux.cpp
 * @brief IThread / IMutex / ISemaphore의 Linux 구현체
 *
 * 포팅 가이드:
 *   - Windows : CreateThread / CRITICAL_SECTION / HANDLE(Semaphore)로 교체
 *   - FreeRTOS: xTaskCreate / xSemaphoreCreateMutex / xSemaphoreCreateCounting으로 교체
 *   인터페이스는 동일하므로 이 파일만 교체하면 됨.
 */

#include "os_abstraction/thread.hpp"

#include <condition_variable>
#include <mutex>
#include <stdexcept>
#include <thread>

namespace payment::os {

// ─── LinuxThread ─────────────────────────────────────────────────────────────

class LinuxThread : public IThread {
public:
    ~LinuxThread() override {
        if (thread_.joinable()) thread_.detach();
    }

    bool start(const std::string& /*name*/, int /*stack_size*/,
               ThreadFunc func) override {
        if (thread_.joinable()) return false;
        thread_ = std::thread(std::move(func));
        return true;
    }

    void join() override {
        if (thread_.joinable()) thread_.join();
    }

    void detach() override {
        if (thread_.joinable()) thread_.detach();
    }

    bool joinable() const noexcept override { return thread_.joinable(); }

private:
    std::thread thread_;
};

// ─── LinuxMutex ──────────────────────────────────────────────────────────────

class LinuxMutex : public IMutex {
public:
    void lock()   override { mutex_.lock(); }
    void unlock() override { mutex_.unlock(); }
    bool try_lock() noexcept override {
        try { return mutex_.try_lock(); }
        catch (...) { return false; }
    }

private:
    std::mutex mutex_;
};

// ─── LinuxSemaphore ──────────────────────────────────────────────────────────

class LinuxSemaphore : public ISemaphore {
public:
    explicit LinuxSemaphore(int initial) : count_(initial) {}

    void give() override {
        {
            std::lock_guard<std::mutex> lk(mutex_);
            ++count_;
        }
        cv_.notify_one();
    }

    bool take(int timeout_ms) override {
        std::unique_lock<std::mutex> lk(mutex_);
        if (timeout_ms < 0) {
            // 무한 대기
            cv_.wait(lk, [this] { return count_ > 0; });
            --count_;
            return true;
        }
        bool ok = cv_.wait_for(lk,
                               std::chrono::milliseconds(timeout_ms),
                               [this] { return count_ > 0; });
        if (ok) --count_;
        return ok;
    }

private:
    std::mutex              mutex_;
    std::condition_variable cv_;
    int                     count_;
};

// ─── 팩토리 ──────────────────────────────────────────────────────────────────

std::unique_ptr<IThread>    make_thread()                       { return std::make_unique<LinuxThread>(); }
std::unique_ptr<IMutex>     make_mutex()                        { return std::make_unique<LinuxMutex>(); }
std::unique_ptr<ISemaphore> make_semaphore(int initial_count)   { return std::make_unique<LinuxSemaphore>(initial_count); }

} // namespace payment::os
