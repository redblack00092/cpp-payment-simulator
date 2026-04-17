add_executable(payment_flow payment_flow.cpp)
target_link_libraries(payment_flow PRIVATE iso8583)

if(HAVE_OPENSSL)
    add_executable(mtls_payment mtls_payment.cpp)
    target_link_libraries(mtls_payment
        PRIVATE iso8583 pki network OpenSSL::SSL OpenSSL::Crypto
    )

    add_executable(full_payment_flow full_payment_flow.cpp)
    target_link_libraries(full_payment_flow
        PRIVATE iso8583 pki network emv os_abstraction OpenSSL::SSL OpenSSL::Crypto
    )
endif()
