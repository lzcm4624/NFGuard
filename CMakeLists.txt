cmake_minimum_required(VERSION 3.16)
project(nfguard CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(nfguard
    src/main.cpp
    src/common.cpp
    src/config.cpp
    src/rules.cpp
    src/sniff.cpp
    src/nfqueue.cpp
    src/iptables.cpp
    src/apps.cpp
    src/net.cpp
    src/cloud.cpp
    src/engine.cpp
)

target_include_directories(nfguard PRIVATE src)
target_compile_options(nfguard PRIVATE -O2 -Wall -Wextra -Wno-unused-parameter -fno-ident)
target_link_options(nfguard PRIVATE -static -pthread -s)
target_link_libraries(nfguard PRIVATE pthread z ssl crypto)

add_executable(nfguard_tests
    tests/test_core.cpp
    src/common.cpp
    src/rules.cpp
    src/sniff.cpp
    src/net.cpp
)
target_include_directories(nfguard_tests PRIVATE src)
target_compile_options(nfguard_tests PRIVATE -O2 -Wall -Wextra -Wno-unused-parameter)
target_link_options(nfguard_tests PRIVATE -static -pthread -s)
target_link_libraries(nfguard_tests PRIVATE pthread z ssl crypto)
