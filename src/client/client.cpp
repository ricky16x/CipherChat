/*
 * CipherChat - client implementation
 */

#include "client.hpp"

#include "protocol.hpp"
#include "utils.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <csignal>
#include <cstring>
#include <iostream>
#include <optional>
#include <sstream>

namespace cipherchat {

namespace {
constexpr std::size_t kRoomKeySize = 32;

std::vector<uint8_t> control_aad(uint16_t client_id) {
    // build control AAD header for GCM
    std::vector<uint8_t> aad = {'C', 'T', 'R', 'L'};
    // append client id high/low bytes
    aad.push_back(static_cast<uint8_t>(client_id >> 8));
    aad.push_back(static_cast<uint8_t>(client_id & 0xFF));
    // return the assembled AAD
    return aad;
}

std::vector<uint8_t> chat_aad(uint16_t room_id, uint16_t sender_id) {
    // make chat AAD prefix (room + sender identifiers)
    std::vector<uint8_t> aad = {'C', 'H', 'A', 'T'};
    // attach room id (big-endian)
    aad.push_back(static_cast<uint8_t>(room_id >> 8));
    aad.push_back(static_cast<uint8_t>(room_id & 0xFF));
    // attach sender id (big-endian)
    aad.push_back(static_cast<uint8_t>(sender_id >> 8));
    aad.push_back(static_cast<uint8_t>(sender_id & 0xFF));
    // done, return AAD
    return aad;
}
} // namespace

// tiny ctor: initialize client object
CipherChatClient::CipherChatClient() {
    // nothing to construct explicitly yet
    // kept here so we can add inline notes and expand later
}

CipherChatClient::~CipherChatClient() {
    close_connection();
}

void CipherChatClient::close_connection() {
    // stop loops, wake the reader, join it, and only then release the fd
    // (closing first would let the reader recv() on a closed/reused fd)
    running_ = false;
    connected_ = false;
    if (socket_fd_ >= 0) {
        ::shutdown(socket_fd_, SHUT_RDWR);
    }
    if (reader_thread_.joinable()) {
        reader_thread_.join();
    }
    if (socket_fd_ >= 0) {
        ::close(socket_fd_);
        socket_fd_ = -1;
    }
}

std::string CipherChatClient::current_username() {
    std::lock_guard<std::mutex> lock(peer_mutex_);
    return username_;
}

bool CipherChatClient::connect_to_server(const std::string& host,
                                         uint16_t port,
                                         const std::string& username) {
    // connect to server: resolve, connect, then handshake
    host_ = host;
    port_ = port;
    username_ = username;

    // resolve the host (IP literal or DNS name) to IPv4 addresses
    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* results = nullptr;
    std::string port_str = std::to_string(port_);
    int gai = ::getaddrinfo(host_.c_str(), port_str.c_str(), &hints, &results);
    if (gai != 0 || !results) {
        log_error("Unable to resolve host " + host_ + ": " + ::gai_strerror(gai));
        return false;
    }

    // try each address until one connects
    int last_errno = 0;
    for (addrinfo* ai = results; ai != nullptr; ai = ai->ai_next) {
        int fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) {
            last_errno = errno;
            continue;
        }
        if (::connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) {
            socket_fd_ = fd;
            break;
        }
        last_errno = errno;
        ::close(fd);
    }
    ::freeaddrinfo(results);
    if (socket_fd_ < 0) {
        log_error("connect() failed: " + std::string(std::strerror(last_errno)));
        return false;
    }

    // perform the handshake to establish encryption keys
    bool handshake_ok = false;
    try {
        handshake_ok = perform_handshake();
    } catch (const std::exception& ex) {
        log_error(std::string("Handshake error: ") + ex.what());
    }
    if (!handshake_ok) {
        log_error("Handshake with server failed");
        ::close(socket_fd_);
        socket_fd_ = -1;
        return false;
    }

    // start background reader loop
    running_ = true;
    connected_ = true;
    reader_thread_ = std::thread(&CipherChatClient::reader_loop, this);
    return true;
}

bool CipherChatClient::perform_handshake() {
    // handshake with server: receive server hello, send client hello, ack
    auto frame_opt = receive_frame(socket_fd_);
    if (!frame_opt.has_value() || frame_opt->kind != MessageKind::Handshake) {
        return false;
    }
    // parse server hello KV payload
    std::string server_msg(frame_opt->payload.begin(), frame_opt->payload.end());
    auto server_kv = parse_kv_string(server_msg);
    if (server_kv["type"] != "server_hello") {
        return false;
    }

    // decode server's public key
    auto pub_opt = base64_decode(server_kv["pub"]);
    if (!pub_opt.has_value()) {
        return false;
    }
    server_public_ = pub_opt.value();

    // make our keypair and derive the shared control key
    client_keys_ = generate_x25519_keypair();
    auto shared = compute_x25519_shared(client_keys_.private_key, server_public_);
    control_key_ = hkdf_sha256(shared, "cipherchat-control", 32);

    // send client hello with our public key and name
    std::map<std::string, std::string> response{
        {"type", "client_hello"},
        {"pub", base64_encode(client_keys_.public_key)},
        {"name", username_}
    };

    Frame reply;
    reply.kind = MessageKind::Handshake;
    std::string reply_payload = kv_string(response);
    reply.payload.assign(reply_payload.begin(), reply_payload.end());
    if (!send_frame(socket_fd_, reply)) {
        return false;
    }

    // expect handshake ack from server
    auto ack_opt = receive_frame(socket_fd_);
    if (!ack_opt.has_value() || ack_opt->kind != MessageKind::Handshake) {
        return false;
    }
    std::string ack_msg(ack_opt->payload.begin(), ack_opt->payload.end());
    auto ack_kv = parse_kv_string(ack_msg);
    if (ack_kv["type"] != "handshake_ack") {
        return false;
    }
    // store assigned client id
    int assigned = std::stoi(ack_kv["id"]);
    if (assigned <= 0 || assigned > 0xFFFF) {
        return false;
    }
    client_id_ = static_cast<uint16_t>(assigned);
    log_info("Connected as #" + std::to_string(client_id_) + " (" + username_ + ")");
    return true;
}

void CipherChatClient::run() {
    // main interactive loop: read from stdin and act
    if (!connected_) {
        std::cerr << "Not connected to any server.\n";
        return;
    }

    // show prompt before reading first line
    show_prompt();
    std::string line;
    // read user input until EOF or quit
    while (running_ && std::getline(std::cin, line)) {
        // check for shutdown requested while blocking on getline
        if (!running_) {
            break;
        }
        // handle the typed command or message
        try {
            process_user_input(line);
        } catch (const std::exception& ex) {
            log_error(std::string("Command failed: ") + ex.what());
        }
        if (!running_) {
            break;
        }
        // redisplay prompt after each command
        show_prompt();
    }

    // clean up sockets and threads on exit
    close_connection();
}

bool CipherChatClient::send_control(const std::map<std::string, std::string>& kv) {
    // quick no-op if not connected
    if (!connected_) {
        return false;
    }
    // turn kv into a flat string payload
    std::string message = kv_string(kv);
    // prepare plaintext bytes
    std::vector<uint8_t> plaintext(message.begin(), message.end());
    // AAD includes our client id for control messages
    auto aad = control_aad(client_id_);
    // encrypt using control key
    auto wrapped = aes256_gcm_encrypt(control_key_, plaintext, aad);
    // pack nonce/ciphertext/tag into frame payload
    auto packed = pack_control_payload(wrapped.nonce, wrapped.data, wrapped.tag);
    Frame frame{MessageKind::Control, std::move(packed)};
    // send and return success
    return send_frame(socket_fd_, frame);
}

void CipherChatClient::reader_loop() {
    // background read loop: dispatch frames to handlers
    while (running_) {
        // block until a frame arrives or the socket closes
        auto frame_opt = receive_frame(socket_fd_);
        if (!frame_opt.has_value()) {
            if (running_) {
                log_warn("Server disconnected. Press Enter to exit.");
            }
            running_ = false;
            connected_ = false;
            break;
        }
        const Frame& frame = frame_opt.value();
        // simple dispatch based on frame kind
        if (frame.kind == MessageKind::Control) {
            handle_control_payload(frame.payload);
        } else if (frame.kind == MessageKind::ChatCipher) {
            handle_chat_payload(frame.payload);
        } else if (frame.kind == MessageKind::Handshake) {
            // Unexpected handshake message after initialization.
            std::string text(frame.payload.begin(), frame.payload.end());
            log_warn("Unexpected handshake payload: " + text);
        }
    }
}

void CipherChatClient::handle_control_payload(const std::vector<uint8_t>& payload) {
    // ignore control messages until we have an id
    if (client_id_ == 0) {
        return;
    }
    // split payload into nonce/ciphertext/tag
    std::vector<uint8_t> nonce;
    std::vector<uint8_t> ciphertext;
    std::vector<uint8_t> tag;
    if (!unpack_control_payload(payload, nonce, ciphertext, tag)) {
        log_warn("Invalid control payload from server");
        return;
    }

    Ciphertext wrapped{nonce, ciphertext, tag};
    try {
        // AAD for control messages uses our client id
        auto aad = control_aad(client_id_);
        // decrypt control payload (may throw on auth fail)
        auto plaintext = aes256_gcm_decrypt(control_key_, wrapped, aad);
        std::string message(plaintext.begin(), plaintext.end());
        auto kv = parse_kv_string(message);
        auto type_it = kv.find("type");
        if (type_it == kv.end()) {
            return;
        }
        const std::string& type = type_it->second;
        if (type == "room_list") {
            // list rooms to stdout
            std::cout << "\nRooms:\n";
            auto rooms_data = split(kv["rooms"], ',');
            for (const auto& entry : rooms_data) {
                if (entry.empty()) {
                    continue;
                }
                auto parts = split(entry, ':');
                if (parts.size() == 2) {
                    std::cout << "  #" << parts[0] << " - " << parts[1] << "\n";
                } else {
                    std::cout << "  " << entry << "\n";
                }
            }
            std::cout.flush();
        } else if (type == "join_ok") {
            // joined a room; store current room id
            auto id_it = kv.find("id");
            if (id_it != kv.end()) {
                current_room_id_ = static_cast<uint16_t>(std::stoi(id_it->second));
            }
            std::cout << "\nJoined room: " << kv.at("room") << std::endl;
        } else if (type == "room_key") {
            // server sent an encrypted room key
            auto decoded = base64_decode(kv.at("key"));
            if (!decoded.has_value() || decoded->size() != kRoomKeySize) {
                log_warn("Failed to decode room key");
            } else {
                uint16_t id = static_cast<uint16_t>(std::stoi(kv.at("id")));
                update_room_key(kv.at("room"), id, decoded.value());
                current_room_id_ = id;
                std::cout << "\n[security] Updated key for room " << kv.at("room") << std::endl;
            }
        } else if (type == "rename_ok") {
            // server accepted our new nickname
            {
                std::lock_guard<std::mutex> lock(peer_mutex_);
                username_ = kv.at("name");
            }
            std::cout << "\n[info] Renamed to " << kv.at("name") << std::endl;
        } else if (type == "info") {
            // generic info message
            std::cout << "\n[info] " << kv.at("message") << std::endl;
        } else if (type == "error") {
            // error from server
            std::cout << "\n[error] " << kv.at("message") << std::endl;
        } else if (type == "peer_event") {
            // someone joined/left/renamed in the room
            uint16_t peer_id = static_cast<uint16_t>(std::stoi(kv.at("id")));
            const std::string& event = kv.at("event");
            const std::string& user = kv.at("user");
            if (event == "join") {
                {
                    // update local peer name map
                    std::lock_guard<std::mutex> lock(peer_mutex_);
                    peer_names_[peer_id] = user;
                }
                std::cout << "\n[room] " << user << " joined " << kv.at("room") << std::endl;
            } else if (event == "leave") {
                std::cout << "\n[room] " << user << " left " << kv.at("room") << std::endl;
                {
                    // remove the peer from our map
                    std::lock_guard<std::mutex> lock(peer_mutex_);
                    peer_names_.erase(peer_id);
                }
            } else if (event == "rename") {
                auto arrow_pos = user.find("->");
                std::string display = user;
                if (arrow_pos != std::string::npos) {
                    std::string new_name = trim(user.substr(arrow_pos + 2));
                    std::lock_guard<std::mutex> lock(peer_mutex_);
                    peer_names_[peer_id] = new_name;
                }
                std::cout << "\n[room] " << display << std::endl;
            }
        } else if (type == "peer_list") {
            // full roster for a room
            auto entries = split(kv.at("members"), ',');
            {
                std::lock_guard<std::mutex> lock(peer_mutex_);
                for (const auto& entry : entries) {
                    if (entry.empty()) {
                        continue;
                    }
                    auto parts = split(entry, ':');
                    if (parts.size() != 2) {
                        continue;
                    }
                    uint16_t id = static_cast<uint16_t>(std::stoi(parts[0]));
                    peer_names_[id] = parts[1];
                }
            }
            std::cout << "\n[room] roster for " << kv.at("room") << ": " << kv.at("members") << std::endl;
        }
    } catch (const std::exception& ex) {
        log_error(std::string("Control decrypt failed: ") + ex.what());
    }
}

void CipherChatClient::handle_chat_payload(const std::vector<uint8_t>& payload) {
    // try to decode the chat envelope
    auto env_opt = unpack_chat_envelope(payload);
    if (!env_opt.has_value()) {
        log_warn("Failed to unpack chat payload");
        return;
    }
    auto env = env_opt.value();
    // ensure we have the room key for this message
    auto room_opt = room_by_id(env.room_id);
    if (!room_opt.has_value()) {
        log_warn("Missing key for room id " + std::to_string(env.room_id));
        return;
    }

    Ciphertext ctx{env.nonce, env.ciphertext, env.tag};
    try {
        // decrypt using room key and chat-specific AAD
        auto aad = chat_aad(env.room_id, env.sender_id);
        auto plaintext = aes256_gcm_decrypt(room_opt->key, ctx, aad);
        std::string message(plaintext.begin(), plaintext.end());
        std::string sender_name;
        {
            std::lock_guard<std::mutex> lock(peer_mutex_);
            if (env.sender_id == client_id_) {
                // message from self
                sender_name = username_;
            } else {
                // look up peer display name
                auto it = peer_names_.find(env.sender_id);
                sender_name = (it != peer_names_.end()) ? it->second : ("user#" + std::to_string(env.sender_id));
            }
        }
        // print the chat line
        std::cout << "\n[" << room_opt->name << "] " << sender_name << ": " << message << std::endl;
    } catch (const std::exception& ex) {
        log_error(std::string("Failed to decrypt chat message: ") + ex.what());
    }
}

void CipherChatClient::process_user_input(const std::string& line) {
    // process a single line of user input (commands or chat)
    std::string trimmed = trim(line);
    if (trimmed.empty()) {
        return;
    }
    // split commands into the command word and its (single) argument
    std::string command;
    std::string argument;
    if (trimmed[0] == '/') {
        std::istringstream iss(trimmed);
        iss >> command >> argument;
    }

    // quit command
    if (command == "/quit") {
        running_ = false;
        return;
    }
    // show help
    if (command == "/help") {
        std::cout << "\nCommands:\n"
                  << "  /rooms          - list rooms\n"
                  << "  /join <room>    - join or create room (name or numeric id)\n"
                  << "  /leave          - leave current room\n"
                  << "  /rename <name>  - change nickname\n"
                  << "  /quit           - exit client\n"
                  << "  <text>          - send message to current room\n";
        return;
    }
    // list available rooms
    if (command == "/rooms") {
        send_control({{"type", "list"}});
        return;
    }
    // join by name or id
    if (command == "/join") {
        if (argument.empty()) {
            std::cout << "\nUsage: /join <room>" << std::endl;
            return;
        }
        bool numeric = std::all_of(argument.begin(), argument.end(), [](unsigned char ch) { return std::isdigit(ch); });
        if (numeric) {
            send_control({{"type", "join_id"}, {"id", argument}});
        } else if (!is_valid_name(argument)) {
            std::cout << "\nRoom names are 1-32 chars of A-Z a-z 0-9 _ - ." << std::endl;
        } else {
            send_control({{"type", "join"}, {"room", argument}});
        }
        return;
    }
    // leave the current room
    if (command == "/leave") {
        send_control({{"type", "leave"}});
        current_room_id_ = 0;
        return;
    }
    // rename command (username_ is updated when the server confirms)
    if (command == "/rename") {
        if (argument.empty()) {
            std::cout << "\nUsage: /rename <new_name>" << std::endl;
            return;
        }
        if (!is_valid_name(argument)) {
            std::cout << "\nNames are 1-32 chars of A-Z a-z 0-9 _ - ." << std::endl;
            return;
        }
        send_control({{"type", "rename"}, {"name", argument}});
        return;
    }
    if (!command.empty()) {
        std::cout << "\nUnknown command " << command << " (try /help)" << std::endl;
        return;
    }

    // if we get here it's a chat message to send
    if (current_room_id_ == 0) {
        std::cout << "\nJoin a room first with /join <room>" << std::endl;
        return;
    }
    auto room_opt = room_by_id(current_room_id_);
    if (!room_opt.has_value()) {
        std::cout << "\nMissing room key; request /join again." << std::endl;
        return;
    }

    // encrypt the message for the room and send
    std::vector<uint8_t> plaintext(trimmed.begin(), trimmed.end());
    auto aad = chat_aad(room_opt->id, client_id_);
    auto cipher = aes256_gcm_encrypt(room_opt->key, plaintext, aad);
    ChatCipherEnvelope env;
    env.room_id = room_opt->id;
    env.sender_id = client_id_;
    env.nonce = cipher.nonce;
    env.ciphertext = cipher.data;
    env.tag = cipher.tag;

    auto payload = pack_chat_envelope(env);
    Frame frame{MessageKind::ChatCipher, payload};
    if (!connected_ || !send_frame(socket_fd_, frame)) {
        log_warn("Failed to send chat message");
    }
}

std::optional<RoomKey> CipherChatClient::room_by_name(const std::string& name) {
    // find room by name while holding the lock
    std::lock_guard<std::mutex> lock(room_mutex_);
    for (const auto& [id, room] : rooms_) {
        // check name equality
        if (room.name == name) {
            return room;
        }
    }
    // not found
    return std::nullopt;
}

std::optional<RoomKey> CipherChatClient::room_by_id(uint16_t id) {
    // lookup room key under lock
    std::lock_guard<std::mutex> lock(room_mutex_);
    auto it = rooms_.find(id);
    if (it == rooms_.end()) {
        // not present
        return std::nullopt;
    }
    // return the found RoomKey
    return it->second;
}

void CipherChatClient::update_room_key(const std::string& name,
                                       uint16_t id,
                                       const std::vector<uint8_t>& key) {
    // store or replace the room key
    std::lock_guard<std::mutex> lock(room_mutex_);
    RoomKey room;
    room.id = id;
    room.name = name;
    room.key = key;
    // assign/overwrite entry
    rooms_[id] = room;
}

void CipherChatClient::show_prompt() {
    // print a compact prompt showing current room
    std::string room_name = "?";
    uint16_t room_id = current_room_id_;
    if (room_id != 0) {
        auto room = room_by_id(room_id);
        if (room.has_value()) {
            room_name = room->name;
        }
    }
    // flush so prompt appears immediately
    std::cout << "[" << room_name << "]> " << std::flush;
}

} // namespace cipherchat

