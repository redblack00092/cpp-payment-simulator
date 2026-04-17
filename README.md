# cpp-payment-simulator

실제 단말기 없이 소프트웨어로 **결제 단말기 ↔ VAN사 구간을 재현**한 C++17 시뮬레이터.  
ISO 8583 메시지 처리, 3계층 PKI + mTLS, EMV TLV/Cryptogram, OS 추상화 레이어를 단계별로 구현.

---

## 프로젝트 구조

```
cpp-payment-simulator/
├── include/
│   ├── iso8583/        # Phase 1: ISO 8583 메시지 인터페이스
│   ├── pki/            # Phase 2: X.509 빌더 / TLS 컨텍스트 인터페이스
│   ├── network/        # Phase 2: VAN 서버 / 단말기 클라이언트 인터페이스
│   ├── emv/            # Phase 3: TLV 파서/빌더, ARQC/ARPC 크립토그램
│   └── os_abstraction/ # Phase 4: ISocket, IThread, IMutex, ISemaphore, ITimer
├── src/                # 각 Phase 구현체
├── tests/              # GoogleTest 단위·통합 테스트
└── examples/           # 실행 가능한 데모 프로그램
```

---

## 빌드 방법

### 요구사항
- C++17 컴파일러 (GCC 10+, Clang 12+)
- CMake 3.16+
- OpenSSL 3.0+ (`libssl-dev`)

### 빌드 및 테스트

```bash
# Debug (ASan / UBSan 포함)
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -- -j$(nproc)

# 전체 테스트 실행
build/tests/test_iso8583   # Phase 1: 27 tests
build/tests/test_mtls      # Phase 2: 12 tests
build/tests/test_emv       # Phase 3: 28 tests
build/tests/test_os        # Phase 4: 16 tests

# 전체 통합 데모
build/examples/full_payment_flow
```

### Release 빌드

```bash
cmake -S . -B build_rel -DCMAKE_BUILD_TYPE=Release
cmake --build build_rel -- -j$(nproc)
```

---

## 구현 포인트

| Phase | 모듈 | 핵심 구현 | 테스트 수 |
|-------|------|-----------|-----------|
| **1** | ISO 8583 | Bitmap 기반 가변 필드, 직렬화/역직렬화, MTI 파싱 | 27 |
| **2** | 3계층 PKI + mTLS | RSA 2048 인메모리 CA 체인, TLS 1.2 고정, CRL 체크(leaf only), mTLS | 12 |
| **3** | EMV TLV + Cryptogram | BER-TLV 파서/빌더, ARQC/ARPC (HMAC-SHA256), AID 선택, Field 55 | 28 |
| **4** | OS 추상화 | ISocket/IThread/IMutex/ISemaphore/ITimer Linux 구현체, 팩토리 패턴 | 16 |
| | | **합계** | **83** |

---

## Phase별 구현 상세

### Phase 1 – ISO 8583

- **Bitmap**: 기본 비트맵(8바이트) + 2차 비트맵 자동 확장, field 2~128 지원
- **Message**: MTI(4자리) + Bitmap + 가변 길이 필드 직렬화/역직렬화
- **주요 필드**: PAN(F2, LLVAR), 처리코드(F3), 금액(F4), STAN(F11), 승인코드(F38), 응답코드(F39), EMV데이터(F55)

### Phase 2 – 3계층 PKI + mTLS

- **X.509 체인**: Root CA → Intermediate CA → 단말기 인증서, VAN 서버 인증서 (모두 인메모리 생성)
- **TLS 1.2 고정**: TLS 1.3에서 `SSL_accept()` 반환 후 클라이언트 인증서 검증 비동기 완료 문제 회피
- **CRL**: `X509_V_FLAG_CRL_CHECK` (leaf only) — `CRL_CHECK_ALL`은 Root CA CRL 필요로 배제
- **WSL2 호환**: `shutdown(SHUT_RDWR)` 선행 → blocking `accept()` 즉시 해제
- **Quiet shutdown**: `SSL_set_quiet_shutdown(1)` → `close_notify` 교환 없이 즉시 종료

### Phase 3 – EMV TLV + Cryptogram

- **BER-TLV**: 1/2바이트 태그, short/long-form 길이, constructed 태그 재귀 파싱
- **ARQC**: `HMAC-SHA256(icc_key, CDOL1_input)[0:8]`, 33바이트 입력 (9F02‖9F03‖9F1A‖95‖5F2A‖9A‖9C‖9F37‖82‖9F36)
- **ARPC**: `HMAC-SHA256(icc_key, arqc‖arc)[0:8]`
- **Field 55**: ISO 8583 F55에 EMV TLV 데이터 패킹, Tag 91 (Issuer Auth Data) 응답

### Phase 4 – OS 추상화 레이어

- **인터페이스**: `ISocket`, `IThread`, `IMutex`, `ISemaphore`, `ITimer` (순수 가상 클래스)
- **Linux 구현체**: `LinuxTcpSocket` (non-blocking connect + poll), `LinuxThread` (std::thread), `LinuxMutex` (std::mutex), `LinuxSemaphore` (condition_variable), `LinuxTimer` (std::thread 기반 소프트웨어 타이머)
- **팩토리 패턴**: `make_tcp_socket()`, `make_thread()`, `make_mutex()`, `make_semaphore()`, `make_timer()` — 구현체 교체 시 이 파일만 변경
- **포팅 경로**: `src/os_abstraction/linux/` → Windows(WinSock2/CRITICAL_SECTION), FreeRTOS(FreeRTOS+TCP/xTaskCreate)로 교체 가능

---

## 전체 통합 흐름 (full_payment_flow)

```
[단말기]                                      [VAN 서버]
   │                                               │
   ├─ IThread로 PKI 체인 생성 (백그라운드)          │
   ├─ ITimer로 진행상황 출력                        │
   ├─ AidSelector: Visa/MC 중 priority 선택        │
   ├─ EmvCrypto::generate_arqc()                  │
   ├─ EmvCrypto::build_field55()                  │
   │                                               │
   ├──── 0200 (ISO 8583 + Field 55) ─mTLS────────►│
   │                                               ├─ TlvParser::parse(field55)
   │                                               ├─ EmvCrypto::verify_arqc()
   │                                               ├─ EmvCrypto::generate_arpc()
   │◄──────────────── 0210 (Field 55 Tag 91) ──────┤
   │                                               │
   ├─ TlvParser: Tag 91 추출                        │
   ├─ EmvCrypto::verify_arpc() → 승인 완료          │
   │                                               │
   ├──── 0420 (취소 요청) ──────────────────────►  │
   │◄──────────────── 0430 (취소 완료) ─────────────┤
```

---

## 기술 스택

- **언어**: C++17
- **빌드**: CMake 3.16+, FetchContent (GoogleTest v1.14.0)
- **암호화**: OpenSSL 3.0 (RSA, X.509, TLS, HMAC-SHA256)
- **테스트**: GoogleTest (단위 + 통합), ASan/UBSan (Debug 빌드)
- **플랫폼**: Linux (WSL2 포함)
