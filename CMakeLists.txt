cmake_minimum_required(VERSION 3.16)
project(resonate LANGUAGES CXX C VERSION 0.1.0)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

option(RESONATE_BUILD_TESTS "Build unit tests" ON)
option(RESONATE_BUILD_TOOLS "Build CLI tools" ON)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

add_compile_options(-Wall -Wextra -Wno-unused-parameter)

# ---- dependencies -----------------------------------------------------------
if(ANDROID AND OPENSSL_CRYPTO_LIBRARY)
  # platform/android/CMakeLists.txt pinned a prebuilt tree; wrap it in the
  # same imported target the rest of the build links against.
  add_library(OpenSSL::Crypto STATIC IMPORTED GLOBAL)
  set_target_properties(OpenSSL::Crypto PROPERTIES
    IMPORTED_LOCATION "${OPENSSL_CRYPTO_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${OPENSSL_INCLUDE_DIR}")
else()
  find_package(OpenSSL REQUIRED)
endif()

# OpenSSL (or BoringSSL on Android) is the only external dependency. It
# supplies X25519, Ed25519, ChaCha20-Poly1305, HKDF, SHA and the bignum
# arithmetic SRP needs, so there is nothing else to cross-compile for the NDK.

# ---- core library -----------------------------------------------------------
add_subdirectory(core)

if(RESONATE_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()

if(RESONATE_BUILD_TOOLS AND NOT ANDROID)
  add_subdirectory(tools)
endif()
