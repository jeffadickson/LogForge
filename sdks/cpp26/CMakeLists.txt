cmake_minimum_required(VERSION 3.25)
project(logforge_cpp26 VERSION 2.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(GNUInstallDirs)

add_library(logforge26 INTERFACE)
add_library(LogForge::logforge26 ALIAS logforge26)
target_include_directories(logforge26 INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../cpp/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
if(WIN32)
    target_link_libraries(logforge26 INTERFACE ws2_32)
endif()

add_executable(test_logforge26 tests/test_logforge26.cpp)
target_link_libraries(test_logforge26 PRIVATE logforge26)

install(FILES include/logforge26.hpp DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
