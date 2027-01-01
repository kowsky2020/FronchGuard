cmake_minimum_required(VERSION 3.16)
project(fronchguard_native_bridge LANGUAGES CXX)

# A separate candidate for the frozen Linux i386 dedicated server.
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT CMAKE_SIZEOF_VOID_P EQUAL 4)
    message(FATAL_ERROR "FronchGuard native requires a Linux i386 toolchain")
endif()
set(FG_PROJECT_SOURCE "" CACHE PATH "Verified FronchGuard source headers")
set(FG_HLSDK_ROOT "" CACHE PATH "External, authorized HLSDK directory")
set(FG_METAMOD_ROOT "" CACHE PATH "External, authorized Metamod headers")
set(FG_AUTH_STATICLIB "" CACHE FILEPATH "Verified i686 FronchGuard Auth archive")
foreach(var FG_PROJECT_SOURCE FG_HLSDK_ROOT FG_METAMOD_ROOT FG_AUTH_STATICLIB)
    if(NOT IS_ABSOLUTE "${${var}}" OR NOT EXISTS "${${var}}")
        message(FATAL_ERROR "Supply ${var} as an existing absolute path")
    endif()
endforeach()
find_package(Threads REQUIRED)
add_library(fronchguard_native SHARED
    fg_game_hooks.cpp
    fg_aim_hooks.cpp
    fg_native_entry.cpp
    fg_rehlds_bridge.cpp
    "${FG_PROJECT_SOURCE}/fg_embedded_auth_probe.cpp")
set_target_properties(fronchguard_native PROPERTIES
    OUTPUT_NAME fronchguard_mm_i386 PREFIX ""
    CXX_STANDARD 17 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS YES)
target_include_directories(fronchguard_native PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}" "${FG_PROJECT_SOURCE}" "${FG_METAMOD_ROOT}")
foreach(dir common dlls engine game_shared pm_shared public)
    target_include_directories(fronchguard_native PRIVATE "${FG_HLSDK_ROOT}/${dir}")
endforeach()
target_compile_definitions(fronchguard_native PRIVATE linux __linux__ __USE_GNU)
target_compile_options(fronchguard_native PRIVATE
    -Wall -Wextra -fvisibility=hidden -fstack-protector-strong -msse3)
target_link_libraries(fronchguard_native PRIVATE
    "${FG_AUTH_STATICLIB}" Threads::Threads ${CMAKE_DL_LIBS} m rt util)
target_link_options(fronchguard_native PRIVATE
    -Wl,--exclude-libs,ALL -Wl,-z,defs -Wl,-z,text -Wl,-z,nodelete)
# Intentionally no installation or service actions.
