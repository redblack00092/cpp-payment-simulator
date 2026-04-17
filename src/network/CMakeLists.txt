add_library(network STATIC
    van_server.cpp
    terminal_client.cpp
)

target_include_directories(network PUBLIC
    ${PROJECT_SOURCE_DIR}/include
)

target_link_libraries(network PUBLIC
    iso8583
    pki
    OpenSSL::SSL
    OpenSSL::Crypto
)

target_compile_features(network PUBLIC cxx_std_17)
