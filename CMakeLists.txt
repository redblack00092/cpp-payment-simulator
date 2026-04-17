cmake_minimum_required(VERSION 3.16)
project(cpp-payment-simulator
    VERSION 0.1.0
    DESCRIPTION "Payment terminal <-> VAN simulator (ISO 8583, EMV TLV, mTLS)"
    LANGUAGES CXX
)

# ─── C++ Standard ──────────────────────────────────────────────────────────────
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# ─── Build type default ─────────────────────────────────────────────────────────
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

# ─── Compiler warnings ──────────────────────────────────────────────────────────
add_compile_options(-Wall -Wextra -Wpedantic -Wshadow -Wno-unused-parameter)

if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    add_compile_options(-g -O0 -fsanitize=address,undefined)
    add_link_options(-fsanitize=address,undefined)
elseif(CMAKE_BUILD_TYPE STREQUAL "Release")
    add_compile_options(-O2 -DNDEBUG)
endif()

# ─── Options ────────────────────────────────────────────────────────────────────
option(BUILD_TESTS    "Build unit tests"   ON)
option(BUILD_EXAMPLES "Build examples"     ON)

# ─── Dependencies ───────────────────────────────────────────────────────────────
# OpenSSL: PKI/mTLS 모듈(Phase 2)에서 필요. 없으면 해당 모듈만 비활성화.
find_package(OpenSSL 3.0)
if(OPENSSL_FOUND)
    message(STATUS "OpenSSL version : ${OPENSSL_VERSION}")
    message(STATUS "OpenSSL include : ${OPENSSL_INCLUDE_DIR}")
    message(STATUS "OpenSSL libraries: ${OPENSSL_LIBRARIES}")
    set(HAVE_OPENSSL TRUE)
else()
    message(WARNING
        "OpenSSL 3.x not found – PKI/mTLS modules (Phase 2) will be disabled.\n"
        "  Install: sudo apt-get install libssl-dev\n"
        "  Then re-run cmake.")
    set(HAVE_OPENSSL FALSE)
endif()

# GoogleTest (auto-download)
if(BUILD_TESTS)
    include(FetchContent)
    FetchContent_Declare(
        googletest
        GIT_REPOSITORY https://github.com/google/googletest.git
        GIT_TAG        v1.14.0
    )
    set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    FetchContent_MakeAvailable(googletest)
endif()

# ─── Global include path ─────────────────────────────────────────────────────────
include_directories(${PROJECT_SOURCE_DIR}/include)

# ─── Subdirectories ─────────────────────────────────────────────────────────────
add_subdirectory(src)

if(BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()

if(BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
