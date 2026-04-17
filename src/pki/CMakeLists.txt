add_library(pki STATIC
    x509_builder.cpp
    tls_context.cpp
)

target_include_directories(pki PUBLIC
    ${PROJECT_SOURCE_DIR}/include
)

target_link_libraries(pki PUBLIC
    OpenSSL::SSL
    OpenSSL::Crypto
)

target_compile_features(pki PUBLIC cxx_std_17)
