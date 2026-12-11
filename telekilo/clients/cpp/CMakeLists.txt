cmake_minimum_required(VERSION 3.16)
project(telekilo_cpp C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(monocypher STATIC third_party/monocypher.c third_party/monocypher-ed25519.c)
target_include_directories(monocypher PUBLIC third_party)
target_compile_definitions(monocypher PUBLIC ED25519_SHA512)
target_compile_options(monocypher PRIVATE -O2 -Wall)

add_executable(kilo src/core.cpp src/primitives.cpp src/http.cpp src/main.cpp)
target_include_directories(kilo PRIVATE include third_party)
target_compile_options(kilo PRIVATE -O2 -Wall -Wextra -Wno-unused-parameter)
target_link_libraries(kilo PRIVATE monocypher)

enable_testing()
add_test(NAME cpp_selftest
         COMMAND kilo selftest ${CMAKE_CURRENT_SOURCE_DIR}/../../vectors/interop.flat)
