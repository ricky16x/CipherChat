/*
 * CipherChat client entry point
 */

#include "client.hpp"
#include "utils.hpp"

#include <csignal>
#include <iostream>
#include <string>

using namespace cipherchat;

int main(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "Usage: client <server-host> <port> [username]\n";
        return 1;
    }

    std::string host = argv[1];
    int port_value = 0;
    try {
        std::size_t used = 0;
        port_value = std::stoi(argv[2], &used);
        if (argv[2][used] != '\0') {
            port_value = 0;
        }
    } catch (const std::exception&) {
        port_value = 0;
    }
    if (port_value < 1 || port_value > 65535) {
        std::cerr << "Invalid port: " << argv[2] << "\n";
        return 1;
    }
    uint16_t port = static_cast<uint16_t>(port_value);
    std::string username = (argc >= 4) ? argv[3] : "guest";
    if (!is_valid_name(username)) {
        std::cerr << "Invalid username: use 1-32 chars of A-Z a-z 0-9 _ - .\n";
        return 1;
    }

    // a dropped connection must surface as a send error, not kill the process
    std::signal(SIGPIPE, SIG_IGN);

    CipherChatClient client;
    if (!client.connect_to_server(host, port, username)) {
        std::cerr << "Could not connect to server.\n";
        return 1;
    }

    std::cout << "Connected to " << host << ":" << port << " as " << username << std::endl;
    std::cout << "Type /help for commands.\n";
    client.run();
    return 0;
}

