cmake_minimum_required(VERSION 3.16)
project(CipherChat LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

find_package(OpenSSL REQUIRED)

# -------------------------
# Common library
# -------------------------
add_library(cipherchat_common
    ${PROJECT_SOURCE_DIR}/src/common/crypto.cpp
    ${PROJECT_SOURCE_DIR}/src/common/protocol.cpp
    ${PROJECT_SOURCE_DIR}/src/common/utils.cpp
)

target_include_directories(cipherchat_common
    PUBLIC
        ${PROJECT_SOURCE_DIR}/include
)

target_link_libraries(cipherchat_common
    PUBLIC
        OpenSSL::SSL
        OpenSSL::Crypto
)

# -------------------------
# Server executable
# -------------------------
add_executable(server
    ${PROJECT_SOURCE_DIR}/src/server/main.cpp
    ${PROJECT_SOURCE_DIR}/src/server/server.cpp
)

target_include_directories(server
    PRIVATE
        ${PROJECT_SOURCE_DIR}/include
)

target_link_libraries(server
    PRIVATE
        cipherchat_common
        pthread
)

# -------------------------
# Client executable
# -------------------------
add_executable(client
    ${PROJECT_SOURCE_DIR}/src/client/main.cpp
    ${PROJECT_SOURCE_DIR}/src/client/client.cpp
)

target_include_directories(client
    PRIVATE
        ${PROJECT_SOURCE_DIR}/include
)

target_link_libraries(client
    PRIVATE
        cipherchat_common
        pthread
)

# -------------------------
# Install
# -------------------------
install(TARGETS server client
        RUNTIME DESTINATION bin)
