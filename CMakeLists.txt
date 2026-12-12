cmake_minimum_required(VERSION 3.14)
project(Standard VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

add_compile_options(-O3 -fno-sanitize=all)
add_link_options(-fno-sanitize=all)

# --- Automatic Source Discovery ---
file(GLOB_RECURSE ST_SOURCES "src/St/*.cpp")

# Main Library
add_library(St STATIC ${ST_SOURCES})

# Include Directories
target_include_directories(St PUBLIC 
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

# Alias for consistent usage
if(NOT TARGET St::St)
    add_library(St::St ALIAS St)
endif()

# Tests
option(ST_BUILD_TESTS "Build St tests" ON)

if(ST_BUILD_TESTS)
    enable_testing()

    add_executable(test_ksee tests/test_ksee.cpp)
    target_link_libraries(test_ksee PRIVATE St::St)
    set_target_properties(test_ksee PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/tests")
    add_test(NAME test_ksee COMMAND test_ksee)
endif()
