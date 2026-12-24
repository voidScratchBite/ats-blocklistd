cmake_minimum_required(VERSION 3.20..3.27)
project(ats_blocklistd VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

list(APPEND CMAKE_MODULE_PATH "/usr/pkg/lib/cmake")
find_package(tsapi REQUIRED)
find_package(yaml-cpp REQUIRED)
find_package(OpenSSL REQUIRED)
find_library(BLOCKLIST_LIB blocklist REQUIRED)

enable_testing()

add_atsplugin(ats_blocklistd ats_blocklistd.cc config.cc)
target_include_directories(ats_blocklistd PRIVATE "/usr/pkg/include")
target_link_libraries(ats_blocklistd PRIVATE yaml-cpp::yaml-cpp OpenSSL::SSL ${BLOCKLIST_LIB})

verify_remap_plugin(ats_blocklistd)
