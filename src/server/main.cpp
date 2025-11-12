/*
 * CipherChat server entry point
 */

#include "server.hpp"
#include "utils.hpp"

#include <chrono>
#include <csignal>
#include <iostream>
#include <string>
#include <thread>

using namespace cipherchat;

namespace {
// only async-signal-safe work is allowed in a handler: set a flag and let
// main() perform the actual shutdown
volatile std::sig_atomic_t g_running = 1;

void handle_signal(int) {
    g_running = 0;
}

bool parse_port(const char* text, uint16_t& port) {
    try {
        std::size_t used = 0;
        int value = std::stoi(text, &used);
        if (text[used] != '\0' || value < 1 || value > 65535) {
            return false;
        }
        port = static_cast<uint16_t>(value);
        return true;
    } catch (const std::exception&) {
        return false;
    }
}
} // namespace

int main(int argc, char** argv) {
    // parse CLI args then start server and wait for signal
    std::string bind_addr;
    uint16_t port = 7777;

    if (argc >= 2 && !parse_port(argv[1], port)) {
        std::cerr << "Invalid port: " << argv[1] << "\nUsage: server [port] [bind-address]\n";
        return 1;
    }
    if (argc >= 3) {
        bind_addr = argv[2];
    }

    set_log_level(LogLevel::Info);

    try {
        // construct server
        CipherChatServer server(bind_addr, port);

        // hook termination signals; writes to closed sockets must not kill us
        std::signal(SIGINT, handle_signal);
        std::signal(SIGTERM, handle_signal);
        std::signal(SIGPIPE, SIG_IGN);

        server.start();
        std::cout << "CipherChat server running on " << (bind_addr.empty() ? "0.0.0.0" : bind_addr)
                  << ":" << port << std::endl;

        // Block until termination signal is received
        while (g_running) {
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }

        server.stop();
    } catch (const std::exception& ex) {
        log_error(std::string("Server error: ") + ex.what());
        return 1;
    }

    return 0;
}

