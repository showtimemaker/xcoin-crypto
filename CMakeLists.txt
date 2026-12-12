cmake_minimum_required(VERSION 3.20)

project(xcoin_crypto VERSION 0.1.0 LANGUAGES C)

include(GNUInstallDirs)
include(CTest)

set(XCOIN_CRYPTO_PQCLEAN_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/src/pqcrypto")

file(GLOB_RECURSE XCOIN_CRYPTO_PQCLEAN_SOURCES
    CONFIGURE_DEPENDS
    "${XCOIN_CRYPTO_PQCLEAN_ROOT}/*.c"
)

add_library(xcoin_crypto
    src/xcoin_crypto.c
    ${XCOIN_CRYPTO_PQCLEAN_SOURCES}
)

target_include_directories(xcoin_crypto
    PUBLIC
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
        "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>"
    PRIVATE
        "${XCOIN_CRYPTO_PQCLEAN_ROOT}"
        "${XCOIN_CRYPTO_PQCLEAN_ROOT}/common"
        "${XCOIN_CRYPTO_PQCLEAN_ROOT}/ml-dsa-65"
        "${XCOIN_CRYPTO_PQCLEAN_ROOT}/slh-dsa-sha2-128s"
)

target_compile_features(xcoin_crypto PUBLIC c_std_11)
set_target_properties(xcoin_crypto PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED YES
    C_EXTENSIONS NO
    POSITION_INDEPENDENT_CODE YES
)

if(BUILD_SHARED_LIBS)
    target_compile_definitions(xcoin_crypto
        PRIVATE XCOIN_CRYPTO_BUILD
        PUBLIC XCOIN_CRYPTO_SHARED
    )
endif()

if(WIN32)
    target_link_libraries(xcoin_crypto PRIVATE bcrypt)
elseif(APPLE AND NOT IOS)
    # arc4random_buf is provided by the macOS system libraries.
elseif(ANDROID)
    # Android randombytes uses the Linux getrandom syscall path.
endif()

if(MSVC)
    target_compile_options(xcoin_crypto PRIVATE /W4)
else()
    target_compile_options(xcoin_crypto PRIVATE -Wall -Wextra)
endif()

install(TARGETS xcoin_crypto
    EXPORT xcoin_cryptoTargets
    ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
    RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)
install(FILES include/xcoin_crypto.h
    DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}"
)
install(FILES README.md LICENSE
    DESTINATION "${CMAKE_INSTALL_DATADIR}/doc/xcoin_crypto"
)
install(EXPORT xcoin_cryptoTargets
    FILE xcoin_cryptoTargets.cmake
    NAMESPACE xcoin_crypto::
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/xcoin_crypto"
)

include(CMakePackageConfigHelpers)
configure_package_config_file(
    cmake/xcoin_cryptoConfig.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/xcoin_cryptoConfig.cmake"
    INSTALL_DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/xcoin_crypto"
)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/xcoin_cryptoConfigVersion.cmake"
    VERSION "${PROJECT_VERSION}"
    COMPATIBILITY SameMajorVersion
)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/xcoin_cryptoConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/xcoin_cryptoConfigVersion.cmake"
    DESTINATION "${CMAKE_INSTALL_LIBDIR}/cmake/xcoin_crypto"
)

if(BUILD_TESTING)
    add_subdirectory(tests)
endif()
