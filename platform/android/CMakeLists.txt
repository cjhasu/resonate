# Built by Gradle's externalNativeBuild. The core library is platform-neutral,
# so the only Android-specific target here is the JNI shim.
cmake_minimum_required(VERSION 3.22)
project(resonate_android LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(RESONATE_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(RESONATE_BUILD_TOOLS OFF CACHE BOOL "" FORCE)

# OpenSSL is the core's only dependency, and the NDK does not ship it in a
# linkable form. tools/build_openssl_android.sh produces this tree.
set(OPENSSL_PREBUILT "${CMAKE_CURRENT_SOURCE_DIR}/../../third_party/openssl-android/${ANDROID_ABI}")

if(NOT EXISTS "${OPENSSL_PREBUILT}/lib/libcrypto.a")
  message(FATAL_ERROR
    "OpenSSL for ${ANDROID_ABI} not found at:\n"
    "  ${OPENSSL_PREBUILT}\n"
    "Build it once with:\n"
    "  export ANDROID_NDK_ROOT=<path to your ndk>\n"
    "  tools/build_openssl_android.sh")
endif()

set(OPENSSL_ROOT_DIR "${OPENSSL_PREBUILT}" CACHE PATH "" FORCE)
set(OPENSSL_INCLUDE_DIR "${OPENSSL_PREBUILT}/include" CACHE PATH "" FORCE)
set(OPENSSL_CRYPTO_LIBRARY "${OPENSSL_PREBUILT}/lib/libcrypto.a" CACHE FILEPATH "" FORCE)
set(OPENSSL_USE_STATIC_LIBS TRUE)

# core/ links against the imported target OpenSSL::Crypto. The top-level
# CMakeLists.txt creates it, but this file is the entry point for the Android
# build and adds core/ directly, so the top level never runs -- the target has
# to be created here or configure fails with "links to target OpenSSL::Crypto
# but the target was not found".
if(NOT TARGET OpenSSL::Crypto)
  add_library(OpenSSL::Crypto STATIC IMPORTED GLOBAL)
  set_target_properties(OpenSSL::Crypto PROPERTIES
    IMPORTED_LOCATION "${OPENSSL_CRYPTO_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${OPENSSL_INCLUDE_DIR}")
endif()

add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../../core core_build)

add_library(resonate_jni SHARED jni/resonate_jni.cpp)
target_include_directories(resonate_jni PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../..)
target_link_libraries(resonate_jni PRIVATE resonate_core log)

# Android 15+ devices (Pixel 9, Galaxy Z Fold 6 and newer) run a 16 KB memory
# page size. A shared library laid out for 4 KB pages will not load on them --
# the installer reports the app as "not 16 KB compatible". NDK r27 can emit the
# larger alignment but does not do so by default; r28 makes it the default and
# this flag becomes a no-op.
target_link_options(resonate_jni PRIVATE
  "-Wl,-z,max-page-size=16384"
  "-Wl,-z,common-page-size=16384")
