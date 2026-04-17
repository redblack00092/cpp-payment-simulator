add_library(emv
    tlv.cpp
    crypto.cpp
)

target_link_libraries(emv
    PUBLIC OpenSSL::Crypto
)
