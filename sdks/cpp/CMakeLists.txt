cmake_minimum_required(VERSION 3.20)
project(logforge_cpp VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

add_library(logforge INTERFACE)
add_library(LogForge::logforge ALIAS logforge)
target_include_directories(logforge INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
if(WIN32)
    target_link_libraries(logforge INTERFACE ws2_32)
endif()

add_executable(test_logforge tests/test_logforge.cpp)
target_link_libraries(test_logforge PRIVATE logforge)

install(TARGETS logforge EXPORT logforgeTargets)
install(FILES include/logforge.hpp DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(EXPORT logforgeTargets
    FILE logforgeTargets.cmake
    NAMESPACE LogForge::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/logforge
)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/logforgeConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/logforgeConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/logforgeConfig.cmake"
    @ONLY
)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/logforgeConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/logforgeConfigVersion.cmake"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/logforge
)
