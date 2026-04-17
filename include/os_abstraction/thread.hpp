#pragma once

#include <functional>
#include <memory>
#include <string>

/**
 * @file thread.hpp
 * @brief 스레드 / 동기화 추상화 인터페이스
 *
 * Linux: pthread / std::thread 기반 구현
 * RTOS : FreeRTOS Task 기반 구현 (TODO)
 *
 * 결제 단말기의 전형적인 스레드 구성:
 *   - Main Task: 사용자 입력 처리
 *   - Comm Task: VAN 소켓 송수신
 *   - Timer Task: 타임아웃, 주기 처리
 */

namespace payment::os {

using ThreadFunc = std::function<void()>;

class IThread {
public:
    virtual ~IThread() = default;

    /**
     * 스레드 생성 및 시작.
     * @param name       디버그용 스레드 이름
     * @param stack_size 스택 크기 (bytes, 0이면 플랫폼 기본값)
     * @param func       스레드 진입 함수
     */
    virtual bool start(const std::string& name, int stack_size, ThreadFunc func) = 0;

    virtual void join()    = 0;
    virtual void detach()  = 0;
    virtual bool joinable() const noexcept = 0;
};

class IMutex {
public:
    virtual ~IMutex() = default;
    virtual void lock()   = 0;
    virtual void unlock() = 0;
    virtual bool try_lock() noexcept = 0;
};

class ISemaphore {
public:
    virtual ~ISemaphore() = default;
    virtual void give()                      = 0;  ///< Signal
    virtual bool take(int timeout_ms = -1)   = 0;  ///< Wait (-1 = forever)
};

std::unique_ptr<IThread>    make_thread();
std::unique_ptr<IMutex>     make_mutex();
std::unique_ptr<ISemaphore> make_semaphore(int initial_count = 0);

} // namespace payment::os
