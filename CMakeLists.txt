cmake_minimum_required(VERSION 3.20)
project(png_inspect LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(ENABLE_ASAN "Build with AddressSanitizer" OFF)
option(BUILD_FUZZER "Build the libFuzzer target (needs Clang)" OFF)

if(BUILD_FUZZER)
  # On Windows, Clang's prebuilt libFuzzer uses the static runtime and has no
  # STL container annotations; everything linked with it has to match.
  set(CMAKE_MSVC_RUNTIME_LIBRARY MultiThreaded)
  if(WIN32)
    add_compile_definitions(_DISABLE_VECTOR_ANNOTATION _DISABLE_STRING_ANNOTATION)
  endif()
endif()

if(MSVC AND NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
  add_compile_options(/W4 /EHsc)
else()
  add_compile_options(-Wall -Wextra -Wpedantic -Wshadow)
endif()

if(ENABLE_ASAN)
  if(MSVC AND NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    add_compile_options(/fsanitize=address)
  else()
    add_compile_options(-fsanitize=address -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=address)
  endif()
endif()

add_library(png_parser STATIC src/png_parser.cpp)
target_include_directories(png_parser PUBLIC src)

add_executable(png-inspect src/main.cpp)
target_link_libraries(png-inspect PRIVATE png_parser)

if(BUILD_FUZZER)
  if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
    message(FATAL_ERROR "BUILD_FUZZER requires Clang")
  endif()
  target_compile_options(png_parser PRIVATE -fsanitize=fuzzer-no-link)
  add_executable(parse_fuzzer fuzz/parse_fuzzer.cpp)
  target_compile_options(parse_fuzzer PRIVATE -fsanitize=fuzzer)
  target_link_options(parse_fuzzer PRIVATE -fsanitize=fuzzer)
  target_link_libraries(parse_fuzzer PRIVATE png_parser)
endif()

enable_testing()
add_executable(parser_tests tests/parser_tests.cpp)
target_link_libraries(parser_tests PRIVATE png_parser)
add_test(NAME parser_tests COMMAND parser_tests)
add_test(NAME cli_tests
  COMMAND ${CMAKE_COMMAND} -DTOOL=$<TARGET_FILE:png-inspect>
          -DWRITER=$<TARGET_FILE:parser_tests>
          -DWORK=${CMAKE_CURRENT_BINARY_DIR}/cli_tests
          -P ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_tests.cmake)
