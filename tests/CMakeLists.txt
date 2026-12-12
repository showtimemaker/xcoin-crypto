add_executable(xcoin_crypto_tests test_vectors.c)

target_link_libraries(xcoin_crypto_tests PRIVATE xcoin_crypto)
target_compile_features(xcoin_crypto_tests PRIVATE c_std_11)

if(MSVC)
    target_compile_options(xcoin_crypto_tests PRIVATE /W4)
else()
    target_compile_options(xcoin_crypto_tests PRIVATE -Wall -Wextra)
endif()

set_target_properties(xcoin_crypto_tests PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "$<TARGET_FILE_DIR:xcoin_crypto>"
)

add_test(NAME xcoin_crypto_tests COMMAND xcoin_crypto_tests)
set_tests_properties(xcoin_crypto_tests PROPERTIES TIMEOUT 300)
