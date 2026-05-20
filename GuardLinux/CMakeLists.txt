cmake_minimum_required(VERSION 3.16)
project(GravitGuardLinux LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# JAVA_HOME must be set (used for jni.h / jvmti.h)
if(NOT DEFINED ENV{JAVA_HOME})
    message(FATAL_ERROR "JAVA_HOME environment variable is not set")
endif()

set(JAVA_HOME $ENV{JAVA_HOME})

if(NOT EXISTS "${JAVA_HOME}/include/jni.h")
    message(FATAL_ERROR "jni.h not found under ${JAVA_HOME}/include — is JAVA_HOME pointing at a JDK?")
endif()

# GuardSO — the shared library (loaded via -agentpath and LD_PRELOAD)
add_library(guard SHARED
    src/guard_linux.cpp
    src/hooks_linux.cpp
    src/memory_scanner.cpp
    src/agent_linux.cpp
)

set_target_properties(guard PROPERTIES
    OUTPUT_NAME "guard"
    PREFIX "lib"
    POSITION_INDEPENDENT_CODE ON
)

target_include_directories(guard PRIVATE
    include/
    ${JAVA_HOME}/include
    ${JAVA_HOME}/include/linux
)

target_link_libraries(guard PRIVATE dl pthread)

target_compile_options(guard PRIVATE
    -fvisibility=hidden
    -O2
    -fstack-protector-strong
    -D_FORTIFY_SOURCE=2
    -fPIC
    -Wall
    -Wno-unused-parameter
    -Wno-unused-function
)

target_link_options(guard PRIVATE
    -Wl,-z,relro
    -Wl,-z,now
    -Wl,-z,noexecstack
)

# Launcher binary — equivalent of GravitGuard2.exe on Windows
add_executable(gravitguard src/launcher_linux.cpp)

target_include_directories(gravitguard PRIVATE include/)
target_link_libraries(gravitguard PRIVATE dl)
target_compile_options(gravitguard PRIVATE
    -O2
    -fstack-protector-strong
    -D_FORTIFY_SOURCE=2
    -Wall
)
target_link_options(gravitguard PRIVATE
    -Wl,-z,relro
    -Wl,-z,now
    -Wl,-z,noexecstack
)

install(TARGETS guard gravitguard
    LIBRARY DESTINATION lib
    RUNTIME DESTINATION bin
)
