add_library(iso8583 STATIC
    bitmap.cpp
    message.cpp
)

target_include_directories(iso8583 PUBLIC
    ${PROJECT_SOURCE_DIR}/include
)

target_compile_features(iso8583 PUBLIC cxx_std_17)
