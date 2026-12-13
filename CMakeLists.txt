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
        src/protocol.c
        src/server.c
        src/tls.c
        src/utils.c)

target_compile_definitions(${PROJECT_NAME} PRIVATE _DEFAULT_SOURCE)
target_include_directories(${PROJECT_NAME} PRIVATE ${LIBEVENT_INCLUDE_DIRS} ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_directories(${PROJECT_NAME} PRIVATE ${LIBEVENT_LIBRARY_DIRS})
target_compile_options(${PROJECT_NAME} PRIVATE -Wall -Wextra)

if (LINUX)
    # arc4random lives in libbsd on older glibc
    set(ADDL_LIBS "bsd")
else()
    set(ADDL_LIBS "")
endif()
target_link_libraries(${PROJECT_NAME} PRIVATE ${LIBEVENT_LIBRARIES} ${ADDL_LIBS} OpenSSL::SSL OpenSSL::Crypto)
