cmake_minimum_required(VERSION 3.16)
project(lizen_cpp_sdk VERSION 0.1.0 LANGUAGES C CXX)

# Location of the cargo build output that contains liblizen_sdk_core.{a,lib,so,dylib,dll}.
set(LIZEN_CORE_TARGET_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../../target" CACHE PATH
    "Cargo target directory containing debug/release native SDK core outputs")

# Allow an explicit override (useful for packaged SDKs or CI artefact directories).
set(LIZEN_SDK_CORE_LIBRARY "" CACHE FILEPATH
    "Explicit path to liblizen_sdk_core.a / lizen_sdk_core.lib / shared library")

if(NOT LIZEN_SDK_CORE_LIBRARY)
  # Prefer the Rust staticlib, then fall back to the shared library/import lib.
  set(_lizen_static_candidates
    "${LIZEN_CORE_TARGET_DIR}/release/liblizen_sdk_core.a"
    "${LIZEN_CORE_TARGET_DIR}/release/lizen_sdk_core.lib"
    "${LIZEN_CORE_TARGET_DIR}/debug/liblizen_sdk_core.a"
    "${LIZEN_CORE_TARGET_DIR}/debug/lizen_sdk_core.lib"
  )
  set(_lizen_shared_candidates
    "${LIZEN_CORE_TARGET_DIR}/release/liblizen_sdk_core.dylib"
    "${LIZEN_CORE_TARGET_DIR}/release/liblizen_sdk_core.so"
    "${LIZEN_CORE_TARGET_DIR}/release/lizen_sdk_core.dll.lib"
    "${LIZEN_CORE_TARGET_DIR}/release/liblizen_sdk_core.dll.a"
    "${LIZEN_CORE_TARGET_DIR}/release/lizen_sdk_core.dll"
    "${LIZEN_CORE_TARGET_DIR}/debug/liblizen_sdk_core.dylib"
    "${LIZEN_CORE_TARGET_DIR}/debug/liblizen_sdk_core.so"
    "${LIZEN_CORE_TARGET_DIR}/debug/lizen_sdk_core.dll.lib"
    "${LIZEN_CORE_TARGET_DIR}/debug/liblizen_sdk_core.dll.a"
    "${LIZEN_CORE_TARGET_DIR}/debug/lizen_sdk_core.dll"
  )
  foreach(_candidate IN LISTS _lizen_static_candidates)
    if(EXISTS "${_candidate}")
      set(LIZEN_SDK_CORE_LIBRARY "${_candidate}" CACHE FILEPATH
          "Explicit path to liblizen_sdk_core.a / lizen_sdk_core.lib / shared library" FORCE)
      break()
    endif()
  endforeach()
  if(NOT LIZEN_SDK_CORE_LIBRARY)
    foreach(_candidate IN LISTS _lizen_shared_candidates)
      if(EXISTS "${_candidate}")
        set(LIZEN_SDK_CORE_LIBRARY "${_candidate}" CACHE FILEPATH
            "Explicit path to liblizen_sdk_core.a / lizen_sdk_core.lib / shared library" FORCE)
        break()
      endif()
    endforeach()
  endif()
endif()

if(NOT LIZEN_SDK_CORE_LIBRARY OR NOT EXISTS "${LIZEN_SDK_CORE_LIBRARY}")
  message(FATAL_ERROR
    "lizen-sdk-core native library not found. Run "
    "`cargo build -p lizen-sdk-core --release` (or `--release --target x86_64-pc-windows-msvc`) "
    "or pass -DLIZEN_SDK_CORE_LIBRARY=/abs/path/to/liblizen_sdk_core.{a,lib,dylib,so,dll}")
endif()

message(STATUS "Lizen C++ SDK linking core library: ${LIZEN_SDK_CORE_LIBRARY}")

# Internal interface target carrying the native core header, library and the
# platform system libraries required when linking the Rust staticlib.
add_library(lizen_core_native INTERFACE)
target_include_directories(lizen_core_native INTERFACE
  "${CMAKE_CURRENT_SOURCE_DIR}/../../crates/lizen-sdk-core/include"
)
target_link_libraries(lizen_core_native INTERFACE "${LIZEN_SDK_CORE_LIBRARY}")

if(APPLE)
  target_link_libraries(lizen_core_native INTERFACE "-framework Security" "-framework CoreFoundation")
elseif(UNIX)
  target_link_libraries(lizen_core_native INTERFACE pthread dl m)
elseif(WIN32)
  # Native libraries required by Rust std/ring/getrandom when linking the
  # staticlib (or the MSVC import library) on Windows.
  target_link_libraries(lizen_core_native INTERFACE
    ws2_32 bcrypt userenv advapi32 ntdll crypt32 secur32
  )
endif()

# Header-only C++17 SDK. Consumers link lizen::cpp (this also brings in the
# required include directories, native library and platform system libraries).
add_library(lizen_cpp INTERFACE)
add_library(lizen::cpp ALIAS lizen_cpp)
target_include_directories(lizen_cpp INTERFACE
  "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
target_link_libraries(lizen_cpp INTERFACE lizen_core_native)
target_compile_features(lizen_cpp INTERFACE cxx_std_17)

option(LIZEN_CPP_BUILD_EXAMPLES "Build the C++17 lifecycle example with lizen::cpp" ON)
if(LIZEN_CPP_BUILD_EXAMPLES)
  add_executable(lizen_cpp_lifecycle examples/cpp_lifecycle.cpp)
  target_link_libraries(lizen_cpp_lifecycle PRIVATE lizen::cpp)
  set_target_properties(lizen_cpp_lifecycle PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON)
endif()

option(LIZEN_C_BUILD_BASIC_EXAMPLE "Build the pure C11 basic example against lizen_core.h" ON)
if(LIZEN_C_BUILD_BASIC_EXAMPLE)
  add_executable(lizen_c_basic examples/c_basic.c)
  target_link_libraries(lizen_c_basic PRIVATE lizen_core_native)
  set_target_properties(lizen_c_basic PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
endif()
