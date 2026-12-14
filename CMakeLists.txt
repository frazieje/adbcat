cmake_minimum_required(VERSION 3.25)
project(adbcat C)

set(CMAKE_C_STANDARD 11)

find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBEVENT REQUIRED libevent libevent_openssl)
find_package(OpenSSL REQUIRED)

add_executable(${PROJECT_NAME}
        src/client.c
        src/gateway.c
        src/gateway_sessions.c
        src/hashtable.c
        src/log.c
        src/main.c
        src/platform.c
        src/protocol.c
        src/server.c
        src/tls.c
        src/utils.c)

target_compile_definitions(${PROJECT_NAME} PRIVATE _DEFAULT_SOURCE)
target_include_directories(${PROJECT_NAME} PRIVATE ${LIBEVENT_INCLUDE_DIRS} ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_directories(${PROJECT_NAME} PRIVATE ${LIBEVENT_LIBRARY_DIRS})
target_compile_options(${PROJECT_NAME} PRIVATE -Wall -Wextra)

target_link_libraries(${PROJECT_NAME} PRIVATE ${LIBEVENT_LIBRARIES} OpenSSL::SSL OpenSSL::Crypto)
if (WIN32)
    # C99 printf formats (%zu) regardless of which C runtime MinGW targets
    target_compile_definitions(${PROJECT_NAME} PRIVATE __USE_MINGW_ANSI_STDIO=1)
    target_link_libraries(${PROJECT_NAME} PRIVATE ws2_32 iphlpapi bcrypt)
endif()
