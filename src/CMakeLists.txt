add_subdirectory(iso8583)
add_subdirectory(os_abstraction)

if(HAVE_OPENSSL)
    add_subdirectory(pki)
    add_subdirectory(network)
    add_subdirectory(emv)
endif()
