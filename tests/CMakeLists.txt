add_executable(test_iso8583 test_iso8583.cpp)
target_link_libraries(test_iso8583
    PRIVATE iso8583 GTest::gtest_main
)

add_executable(test_os test_os.cpp)
target_link_libraries(test_os
    PRIVATE os_abstraction GTest::gtest_main
)

if(HAVE_OPENSSL)
    add_executable(test_mtls test_mtls.cpp)
    target_link_libraries(test_mtls
        PRIVATE
            iso8583
            pki
            network
            OpenSSL::SSL
            OpenSSL::Crypto
            GTest::gtest_main
    )

    add_executable(test_emv test_emv.cpp)
    target_link_libraries(test_emv
        PRIVATE
            iso8583
            pki
            network
            emv
            OpenSSL::SSL
            OpenSSL::Crypto
            GTest::gtest_main
    )
endif()

include(GoogleTest)
gtest_discover_tests(test_iso8583)
gtest_discover_tests(test_os PROPERTIES TIMEOUT 30)
if(HAVE_OPENSSL)
    gtest_discover_tests(test_mtls PROPERTIES TIMEOUT 120)
    gtest_discover_tests(test_emv  PROPERTIES TIMEOUT 120)
endif()
