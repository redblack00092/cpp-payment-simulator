add_library(os_abstraction
    linux/socket_linux.cpp
    linux/thread_linux.cpp
    linux/timer_linux.cpp
)

# OS 추상화 레이어는 OpenSSL 불필요 (순수 Linux syscall / std::thread)
# RTOS 포팅 시: linux/ 디렉터리 대신 freertos/ 등을 추가하면 됨
