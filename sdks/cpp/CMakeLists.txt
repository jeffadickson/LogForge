cmake_minimum_required(VERSION 3.20)
project(logforge_cpp LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(logforge INTERFACE)
target_include_directories(logforge INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/include)
if(WIN32)
    target_link_libraries(logforge INTERFACE ws2_32)
endif()

add_executable(test_logforge tests/test_logforge.cpp)
target_link_libraries(test_logforge PRIVATE logforge)
