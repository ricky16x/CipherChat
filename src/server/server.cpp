/*
 * CipherChat - relay server implementation
 */

#include "server.hpp"

#include "crypto.hpp"
#include "protocol.hpp"
#include "utils.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <chrono>
#include <ctime>
#include <fstream>
#include <filesystem>
#include <cstring>
#include <iomanip>
#include <stdexcept>

namespace cipherchat {

namespace {
constexpr const char* kDefaultRoomName = "lobby";
constexpr std::size_t kMaxRoomHistory = 100;

FileLogger g_server_file_logger("logs/server.log");

std::string level_to_short(LogLevel level) {
    switch (level) {
        case LogLevel::Debug:
            return "DEBUG";
        case LogLevel::Info:
            return "INFO";
        case LogLevel::Warn:
            return "WARN";
        case LogLevel::Error:
            return "ERROR";
        default:
            return "LOG";
    }
}
// short name for a log level (e.g. INFO/ERROR)

void server_log(LogLevel level, const std::string& message) {
    // timestamp the message and write both console and file logger
    auto now = std::chrono::system_clock::now();
    std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm tm_now{};
#if defined(_WIN32)
    localtime_s(&tm_now, &tt);
#else
    localtime_r(&tt, &tm_now);
#endif
    char buffer[32];
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", &tm_now);

    // always log to stderr via generic log
    log(level, message);
    std::string prefix = "[" + level_to_short(level) + " " + buffer + "] ";
    try {
        // append to server log file
        g_server_file_logger.write(prefix + message);
    } catch (const std::exception&) {
        // Fall back silently if file logging fails.
    }
}

// convenience: log an info-level server message
inline void server_log_info(const std::string& message) {
    server_log(LogLevel::Info, message);
}

// convenience: log a warn-level server message
inline void server_log_warn(const std::string& message) {
    server_log(LogLevel::Warn, message);
}

// convenience: log an error-level server message
inline void server_log_error(const std::string& message) {
    server_log(LogLevel::Error, message);
}

std::vector<uint8_t> control_aad(uint16_t client_id) {
    // build control AAD header for server-side GCM
    std::vector<uint8_t> aad = {'C', 'T', 'R', 'L'};
    // append client id high/low bytes
    aad.push_back(static_cast<uint8_t>(client_id >> 8));
    aad.push_back(static_cast<uint8_t>(client_id & 0xFF));
    return aad;
}
std::string summarize_hex(const std::vector<uint8_t>& data) {
    // return a shortened hex preview for logs
    auto hex = hex_encode(data);
    if (hex.size() > 96) {
        return hex.substr(0, 96) + "...";
    }
    return hex;
}
} // namespace

CipherChatServer::CipherChatServer(std::string bind_address, uint16_t port)
    : bind_address_(std::move(bind_address)), port_(port) {}

// ctor: save the bind address and port

CipherChatServer::~CipherChatServer() {
    stop();
}

// destructor: stop the server and clean up

void CipherChatServer::start() {
    if (running_) {
        return;
    }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port_);
    if (bind_address_.empty()) {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (inet_pton(AF_INET, bind_address_.c_str(), &addr.sin_addr) != 1) {
        throw std::runtime_error("Invalid bind address: " + bind_address_);
    }

    listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd_ < 0) {
        throw std::runtime_error("Failed to create socket: " + std::string(std::strerror(errno)));
    }

    int opt = 1;
    setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) < 0) {
        int err = errno;
        ::close(listen_fd_);
        listen_fd_ = -1;
        throw std::runtime_error("Failed to bind: " + std::string(std::strerror(err)));
    }

    if (::listen(listen_fd_, 16) < 0) {
        int err = errno;
        ::close(listen_fd_);
        listen_fd_ = -1;
        throw std::runtime_error("Failed to listen: " + std::string(std::strerror(err)));
    }

    std::error_code ec;
    std::filesystem::create_directories("logs", ec);
    if (ec) {
        server_log_warn("Failed to create logs directory: " + ec.message());
    }
    {
        std::ofstream server_log_stream("logs/server.log", std::ios::app);
        server_log_stream << "\n\n";
    }

    server_log_info("CipherChat server listening on port " + std::to_string(port_));
    running_ = true;

    ensure_room_exists(kDefaultRoomName);

    accept_thread_ = std::thread(&CipherChatServer::accept_loop, this);
}

// start listening for incoming connections and spawn accept thread

void CipherChatServer::stop() {
    if (!running_.exchange(false)) {
        return;
    }
    // wake accept(), wait for the accept thread, then release the fd
    if (listen_fd_ >= 0) {
        ::shutdown(listen_fd_, SHUT_RDWR);
    }
    if (accept_thread_.joinable()) {
        accept_thread_.join();
    }
    if (listen_fd_ >= 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
    }

    // wake every worker blocked in recv(); each worker closes its own socket
    std::vector<std::shared_ptr<ClientContext>> open_connections;
    {
        std::lock_guard<std::mutex> lock(clients_mutex_);
        open_connections.assign(connections_.begin(), connections_.end());
    }
    for (auto& client : open_connections) {
        client->active = false;
        std::lock_guard<std::mutex> send_lock(client->send_mutex);
        if (client->socket_fd >= 0) {
            ::shutdown(client->socket_fd, SHUT_RDWR);
        }
    }

    {
        std::unique_lock<std::mutex> lock(workers_mutex_);
        workers_cv_.wait(lock, [this] { return active_workers_ == 0; });
    }

    {
        std::lock_guard<std::mutex> lock(clients_mutex_);
        clients_.clear();
        connections_.clear();
        next_client_id_ = 1;
    }
    {
        std::lock_guard<std::mutex> lock(rooms_mutex_);
        rooms_.clear();
        room_name_to_id_.clear();
        next_room_id_ = 1;
    }

    std::error_code ec_logs;
    std::filesystem::path logs_path{"logs"};
    if (std::filesystem::exists(logs_path, ec_logs)) {
        for (const auto& entry : std::filesystem::directory_iterator(logs_path, ec_logs)) {
            if (ec_logs) {
                break;
            }
            if (!entry.is_regular_file()) {
                continue;
            }
            auto filename = entry.path().filename().string();
            if (filename.rfind("room_", 0) == 0) {
                std::error_code ec_remove;
                std::filesystem::remove(entry.path(), ec_remove);
                if (ec_remove) {
                    server_log_warn("Failed to remove room log " + entry.path().string() + ": " + ec_remove.message());
                }
            }
        }
    }
    std::error_code ec_history;
    std::filesystem::remove_all("history", ec_history);
    server_log_info("Server stopped");
}

// stop the server, wake all client threads and wait for them to finish

void CipherChatServer::accept_loop() {
    while (running_) {
        sockaddr_in client_addr{};
        socklen_t addr_len = sizeof(client_addr);
        int client_fd = ::accept(listen_fd_, reinterpret_cast<sockaddr*>(&client_addr), &addr_len);
        if (client_fd < 0) {
            if (!running_) {
                break;
            }
            if (errno == EINTR || errno == ECONNABORTED) {
                continue;
            }
            server_log_warn("Accept failed: " + std::string(std::strerror(errno)));
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            continue;
        }

        auto client = std::make_shared<ClientContext>();
        client->socket_fd = client_fd;
        client->active = true;

        {
            std::lock_guard<std::mutex> lock(clients_mutex_);
            if (!running_) {
                ::close(client_fd);
                break;
            }
            connections_.insert(client);
        }
        {
            std::lock_guard<std::mutex> lock(workers_mutex_);
            ++active_workers_;
        }
        try {
            std::thread(&CipherChatServer::run_worker, this, client).detach();
        } catch (const std::exception& ex) {
            server_log_error(std::string("Failed to spawn client thread: ") + ex.what());
            {
                std::lock_guard<std::mutex> lock(clients_mutex_);
                connections_.erase(client);
            }
            ::close(client_fd);
            std::lock_guard<std::mutex> lock(workers_mutex_);
            --active_workers_;
            workers_cv_.notify_all();
        }
    }
}

// accept incoming client connections and spawn a handler thread per client

void CipherChatServer::run_worker(std::shared_ptr<ClientContext> client) {
    try {
        handle_client(client);
    } catch (const std::exception& ex) {
        server_log_error(std::string("Client handler exception: ") + ex.what());
    }
    try {
        shutdown_client(client);
    } catch (const std::exception& ex) {
        server_log_error(std::string("Client shutdown exception: ") + ex.what());
    }
    // last thing the worker does: let stop() know it is finished
    std::lock_guard<std::mutex> lock(workers_mutex_);
    --active_workers_;
    workers_cv_.notify_all();
}

// worker thread entry point: run the client and always clean up

void CipherChatServer::handle_client(const std::shared_ptr<ClientContext>& client) {
    server_log_info("Client connected fd=" + std::to_string(client->socket_fd));
    try {
        if (!perform_handshake(client)) {
            server_log_warn("Handshake failed, terminating client fd=" + std::to_string(client->socket_fd));
            return;
        }
    } catch (const std::exception& ex) {
        server_log_error(std::string("Handshake exception: ") + ex.what());
        return;
    }

    while (client->active && running_) {
        auto frame_opt = receive_frame(client->socket_fd);
        if (!frame_opt.has_value()) {
            break;
        }
        const Frame& frame = frame_opt.value();

        if (frame.kind == MessageKind::Control) {
            std::vector<uint8_t> nonce;
            std::vector<uint8_t> ciphertext;
            std::vector<uint8_t> tag;
            if (!unpack_control_payload(frame.payload, nonce, ciphertext, tag)) {
                server_log_warn("Invalid control payload");
                continue;
            }
            Ciphertext wrapped{nonce, ciphertext, tag};
            std::map<std::string, std::string> kv;
            try {
                auto aad = control_aad(client->client_id);
                auto plaintext = aes256_gcm_decrypt(client->control_key, wrapped, aad);
                std::string message(plaintext.begin(), plaintext.end());
                kv = parse_kv_string(message);
            } catch (const std::exception& ex) {
                server_log_error(std::string("Control decrypt failed: ") + ex.what());
                continue;
            }
            try {
                if (!process_control_command(client, kv)) {
                    server_log_warn("Failed to process control command");
                }
            } catch (const std::exception& ex) {
                server_log_error(std::string("Control command failed: ") + ex.what());
            }
        } else if (frame.kind == MessageKind::ChatCipher) {
            auto env_opt = unpack_chat_envelope(frame.payload);
            if (!env_opt.has_value()) {
                server_log_warn("Failed to unpack chat envelope");
                continue;
            }
            relay_chat_message(client, env_opt.value(), frame.payload);
        } else {
            server_log_warn("Unknown frame kind received");
        }
    }
}

// handle one client's lifecycle (handshake, receive frames, process)

bool CipherChatServer::send_frame_to(const std::shared_ptr<ClientContext>& client, const Frame& frame) {
    if (!client) {
        return false;
    }
    std::lock_guard<std::mutex> lock(client->send_mutex);
    if (client->socket_fd < 0) {
        return false;
    }
    return send_frame(client->socket_fd, frame);
}

// send one whole frame to a client without interleaving with other threads

bool CipherChatServer::perform_handshake(const std::shared_ptr<ClientContext>& client) {
    KeyPair server_keys = generate_x25519_keypair();
    std::map<std::string, std::string> kv;
    kv["type"] = "server_hello";
    kv["pub"] = base64_encode(server_keys.public_key);

    Frame hello_frame;
    hello_frame.kind = MessageKind::Handshake;
    std::string hello_payload = kv_string(kv);
    hello_frame.payload.assign(hello_payload.begin(), hello_payload.end());

    if (!send_frame_to(client, hello_frame)) {
        return false;
    }

    auto frame_opt = receive_frame(client->socket_fd);
    if (!frame_opt.has_value()) {
        return false;
    }
    Frame frame = frame_opt.value();
    if (frame.kind != MessageKind::Handshake) {
        return false;
    }

    std::string client_msg(frame.payload.begin(), frame.payload.end());
    auto params = parse_kv_string(client_msg);
    if (params["type"] != "client_hello") {
        return false;
    }
    const auto pub_b64 = params["pub"];
    const auto username = params["name"];
    auto pub_bytes_opt = base64_decode(pub_b64);
    if (!pub_bytes_opt.has_value()) {
        return false;
    }
    auto client_pub = pub_bytes_opt.value();
    auto shared_secret = compute_x25519_shared(server_keys.private_key, client_pub);
    auto control_key = hkdf_sha256(shared_secret, "cipherchat-control", 32);

    uint16_t client_id = 0;
    {
        std::lock_guard<std::mutex> lock(clients_mutex_);
        // skip ids still in use (and 0) if the 16-bit counter wraps
        do {
            client_id = next_client_id_++;
        } while (client_id == 0 || clients_.count(client_id) != 0);
        client->client_id = client_id;
        client->username = is_valid_name(username) ? username : ("guest" + std::to_string(client_id));
        client->control_key = control_key;
        clients_[client_id] = client;
    }

    // ack must reach the client before any room traffic, so send it before
    // the client becomes a lobby member that others can relay to
    std::map<std::string, std::string> welcome_plain{
        {"type", "handshake_ack"},
        {"id", std::to_string(client_id)},
        {"room", kDefaultRoomName}
    };
    Frame ack_frame;
    ack_frame.kind = MessageKind::Handshake;
    std::string ack_payload = kv_string(welcome_plain);
    ack_frame.payload.assign(ack_payload.begin(), ack_payload.end());
    if (!send_frame_to(client, ack_frame)) {
        return false;
    }

    server_log_info("Client #" + std::to_string(client_id) + " authenticated as " + client->username);

    uint16_t lobby_id = ensure_room_exists(kDefaultRoomName);
    if (!join_room(client, lobby_id)) {
        return false;
    }
    send_control(client, {{"type", "room_list"}, {"rooms", room_list_string()}});
    return true;
}

// perform x25519 handshake, assign client id and place them in lobby

bool CipherChatServer::join_room(const std::shared_ptr<ClientContext>& client, uint16_t room_id) {
    if (client->current_room == room_id) {
        send_control(client, {{"type", "info"}, {"message", "Already in room #" + std::to_string(room_id)}});
        return true;
    }

    // add membership and grab the key atomically, so the room can't be
    // destroyed (or recreated as an empty ghost) between the two steps
    std::string room_name;
    std::vector<uint8_t> room_key;
    {
        std::lock_guard<std::mutex> lock(rooms_mutex_);
        auto it = rooms_.find(room_id);
        if (it == rooms_.end()) {
            room_name.clear();
        } else {
            auto& members = it->second.members;
            if (std::find(members.begin(), members.end(), client->client_id) == members.end()) {
                members.push_back(client->client_id);
            }
            room_name = it->second.name;
            room_key = it->second.room_key;
        }
    }
    if (room_name.empty()) {
        send_control(client, {{"type", "error"}, {"message", "Room not found"}});
        return false;
    }

    uint16_t previous_room = client->current_room;
    client->current_room = room_id;
    if (previous_room != 0) {
        remove_client_from_room(previous_room, client->client_id);
        broadcast_room_event(previous_room, "leave", client->client_id, client->username);
    }

    send_control(client, {
        {"type", "room_key"},
        {"room", room_name},
        {"key", base64_encode(room_key)},
        {"id", std::to_string(room_id)}
    });
    send_room_roster(client, room_id);
    send_room_history(client, room_id);
    send_control(client, {{"type", "join_ok"}, {"room", room_name}, {"id", std::to_string(room_id)}});
    broadcast_room_event(room_id, "join", client->client_id, client->username);
    return true;
}

// move a client into a room: membership, key, roster, history, notifications

std::string CipherChatServer::room_list_string() {
    std::lock_guard<std::mutex> lock(rooms_mutex_);
    std::string joined;
    for (const auto& [id, room] : rooms_) {
        if (!joined.empty()) {
            joined += ',';
        }
        joined += std::to_string(id) + ":" + room.name;
    }
    return joined;
}

// "id:name,id:name" list of all rooms

bool CipherChatServer::send_control(const std::shared_ptr<ClientContext>& client, const std::map<std::string, std::string>& kv) {
    if (!client || client->control_key.empty()) {
        return false;
    }
    std::string payload_str = kv_string(kv);
    std::vector<uint8_t> plaintext(payload_str.begin(), payload_str.end());
    auto aad = control_aad(client->client_id);
    auto wrapped = aes256_gcm_encrypt(client->control_key, plaintext, aad);
    auto packed = pack_control_payload(wrapped.nonce, wrapped.data, wrapped.tag);
    Frame frame{MessageKind::Control, std::move(packed)};
    return send_frame_to(client, frame);
}

// send an encrypted control message to the client

bool CipherChatServer::process_control_command(const std::shared_ptr<ClientContext>& client,
                                               const std::map<std::string, std::string>& kv) {
    auto type_it = kv.find("type");
    if (type_it == kv.end()) {
        return false;
    }
    const std::string& type = type_it->second;

    if (type == "join") {
        auto room_it = kv.find("room");
        if (room_it == kv.end()) {
            return false;
        }
        const std::string& room_name = room_it->second;
        if (!is_valid_name(room_name)) {
            send_control(client, {{"type", "error"}, {"message", "Invalid room name (use 1-32 chars: A-Z a-z 0-9 _ - .)"}});
            return true;
        }
        join_room(client, ensure_room_exists(room_name));
        return true;
    }

    if (type == "join_id") {
        auto id_it = kv.find("id");
        if (id_it == kv.end()) {
            return false;
        }
        unsigned long parsed = 0;
        try {
            parsed = std::stoul(id_it->second);
        } catch (const std::exception&) {
            parsed = 0;
        }
        if (parsed == 0 || parsed > 0xFFFF || room_name_by_id(static_cast<uint16_t>(parsed)).empty()) {
            send_control(client, {{"type", "error"}, {"message", "Room id not found"}});
            return true;
        }
        join_room(client, static_cast<uint16_t>(parsed));
        return true;
    }

    if (type == "list") {
        send_control(client, {{"type", "room_list"}, {"rooms", room_list_string()}});
        return true;
    }

    if (type == "leave") {
        if (client->current_room == 0) {
            send_control(client, {{"type", "info"}, {"message", "Not in a room"}});
            return true;
        }
        uint16_t room_id = client->current_room;
        auto room_name = room_name_by_id(room_id);
        client->current_room = 0;
        // notify while the leaver is still listed, then remove (may destroy the room)
        broadcast_room_event(room_id, "leave", client->client_id, client->username);
        remove_client_from_room(room_id, client->client_id);
        send_control(client, {{"type", "info"}, {"message", "Left " + room_name}});
        return true;
    }

    if (type == "rename") {
        auto name_it = kv.find("name");
        if (name_it == kv.end()) {
            return false;
        }
        if (!is_valid_name(name_it->second)) {
            send_control(client, {{"type", "error"}, {"message", "Invalid name (use 1-32 chars: A-Z a-z 0-9 _ - .)"}});
            return true;
        }
        std::string old_name;
        {
            // other threads read username under clients_mutex_ (roster)
            std::lock_guard<std::mutex> lock(clients_mutex_);
            old_name = client->username;
            client->username = name_it->second;
        }
        if (client->current_room != 0) {
            broadcast_room_event(client->current_room, "rename", client->client_id, old_name + "->" + client->username);
        }
        send_control(client, {{"type", "rename_ok"}, {"name", client->username}});
        return true;
    }

    if (type == "rooms_create") {
        auto name_it = kv.find("room");
        if (name_it == kv.end()) {
            return false;
        }
        const std::string& room_name = name_it->second;
        if (!is_valid_name(room_name)) {
            send_control(client, {{"type", "error"}, {"message", "Invalid room name"}});
            return true;
        }
        uint16_t id = ensure_room_exists(room_name);
        send_control(client, {{"type", "info"}, {"message", "Room ready: " + room_name + " (#" + std::to_string(id) + ")"}});
        return true;
    }

    send_control(client, {{"type", "error"}, {"message", "Unknown command"}});
    return false;
}

// handle control commands like join/list/leave/rename/rooms_create

void CipherChatServer::broadcast_room_event(uint16_t room_id,
                                            const std::string& event,
                                            uint16_t actor_id,
                                            const std::string& username) {
    std::vector<uint16_t> member_ids;
    std::string room_name;
    {
        std::lock_guard<std::mutex> lock(rooms_mutex_);
        auto it = rooms_.find(room_id);
        if (it == rooms_.end()) {
            return;
        }
        member_ids = it->second.members;
        room_name = it->second.name;
    }

    for (uint16_t member_id : member_ids) {
        std::shared_ptr<ClientContext> target;
        {
            std::lock_guard<std::mutex> lock(clients_mutex_);
            auto it = clients_.find(member_id);
            if (it == clients_.end()) {
                continue;
            }
            target = it->second;
        }
        if (!target || !target->active) {
            continue;
        }
        send_control(target, {
            {"type", "peer_event"},
            {"event", event},
            {"user", username},
            {"room", room_name},
            {"id", std::to_string(actor_id)}
        });
    }
}

// notify all members in a room about a peer event (join/leave/rename)

uint16_t CipherChatServer::ensure_room_exists(const std::string& room_name) {
    uint16_t room_id = 0;
    {
        std::lock_guard<std::mutex> lock(rooms_mutex_);
        auto it = room_name_to_id_.find(room_name);
        if (it != room_name_to_id_.end()) {
            return it->second;
        }

        // skip ids still in use (and 0) if the 16-bit counter wraps
        do {
            room_id = next_room_id_++;
        } while (room_id == 0 || rooms_.count(room_id) != 0);

        RoomState room;
        room.room_id = room_id;
        room.name = room_name;
        room.room_key = random_bytes(32);
        room_name_to_id_[room_name] = room_id;
        rooms_[room_id] = std::move(room);
    }
    server_log_info("Created room " + room_name + " (#" + std::to_string(room_id) + ")");
    return room_id;
}

// create a room if it doesn't already exist; returns its id

std::optional<uint16_t> CipherChatServer::room_id_by_name(const std::string& name) {
    std::lock_guard<std::mutex> lock(rooms_mutex_);
    auto it = room_name_to_id_.find(name);
    if (it == room_name_to_id_.end()) {
        return std::nullopt;
    }
    return it->second;
}

// look up a room id by its name

std::string CipherChatServer::room_name_by_id(uint16_t room_id) {
    std::lock_guard<std::mutex> lock(rooms_mutex_);
    auto it = rooms_.find(room_id);
    if (it == rooms_.end()) {
        return {};
    }
    return it->second.name;
}

// look up a room name by its id


void CipherChatServer::send_room_roster(const std::shared_ptr<ClientContext>& client, uint16_t room_id) {
    if (!client) {
        return;
    }
    std::string room_name;
    std::vector<std::pair<uint16_t, std::string>> members;
    {
        std::lock_guard<std::mutex> lock(rooms_mutex_);
        auto it = rooms_.find(room_id);
        if (it == rooms_.end()) {
            return;
        }
        room_name = it->second.name;
        for (uint16_t member_id : it->second.members) {
            std::string name;
            {
                std::lock_guard<std::mutex> lock_clients(clients_mutex_);
                auto client_it = clients_.find(member_id);
                if (client_it != clients_.end()) {
                    name = client_it->second->username;
                }
            }
            if (!name.empty()) {
                members.emplace_back(member_id, name);
            }
        }
    }
    std::string encoded;
    for (std::size_t i = 0; i < members.size(); ++i) {
        if (i > 0) {
            encoded += ',';
        }
        encoded += std::to_string(members[i].first) + ":" + members[i].second;
    }
    send_control(client, {
        {"type", "peer_list"},
        {"room", room_name},
        {"id", std::to_string(room_id)},
        {"members", encoded}
    });
}

// send the member list (roster) of a room to a client

void CipherChatServer::send_room_history(const std::shared_ptr<ClientContext>& client, uint16_t room_id) {
    if (!client) {
        return;
    }
    std::deque<std::vector<uint8_t>> history_copy;
    {
        std::lock_guard<std::mutex> lock(rooms_mutex_);
        auto it = rooms_.find(room_id);
        if (it == rooms_.end()) {
            return;
        }
        history_copy = it->second.history_payloads;
    }

    for (const auto& payload : history_copy) {
        Frame frame{MessageKind::ChatCipher, payload};
        if (!send_frame_to(client, frame)) {
            break;
        }
    }
    server_log_info("Replayed " + std::to_string(history_copy.size()) + " messages to client #" +
                    std::to_string(client->client_id) + " for room #" + std::to_string(room_id));
}

// replay recent chat ciphertexts for a room to a client

void CipherChatServer::remove_client_from_room(uint16_t room_id, uint16_t client_id) {
    std::string room_name;
    bool destroy_room = false;
    {
        std::lock_guard<std::mutex> lock(rooms_mutex_);
        auto it = rooms_.find(room_id);
        if (it == rooms_.end()) {
            return;
        }
        auto& members = it->second.members;
        members.erase(std::remove(members.begin(), members.end(), client_id), members.end());
        room_name = it->second.name;
        if (members.empty() && it->second.name != kDefaultRoomName) {
            destroy_room = true;
            rooms_.erase(it);
            room_name_to_id_.erase(room_name);
        }
    }

    if (destroy_room) {
        server_log_info("Destroyed room " + room_name + " (#" + std::to_string(room_id) + ")");
        std::error_code ec;
        std::filesystem::remove("logs/room_" + std::to_string(room_id) + ".log", ec);
        if (ec) {
            server_log_warn("Failed to remove room log for room #" + std::to_string(room_id) + ": " + ec.message());
        }
    }
}

// remove a client from a room and delete the room if it's empty

void CipherChatServer::shutdown_client(const std::shared_ptr<ClientContext>& client) {
    // called exactly once, by the client's own worker thread
    if (!client) {
        return;
    }
    client->active = false;

    if (client->current_room != 0) {
        uint16_t room_id = client->current_room;
        client->current_room = 0;
        broadcast_room_event(room_id, "leave", client->client_id, client->username);
        remove_client_from_room(room_id, client->client_id);
    }

    {
        std::lock_guard<std::mutex> lock(clients_mutex_);
        if (client->client_id != 0) {
            auto it = clients_.find(client->client_id);
            if (it != clients_.end() && it->second == client) {
                clients_.erase(it);
            }
        }
        connections_.erase(client);
    }

    {
        std::lock_guard<std::mutex> lock(client->send_mutex);
        if (client->socket_fd >= 0) {
            ::shutdown(client->socket_fd, SHUT_RDWR);
            ::close(client->socket_fd);
            client->socket_fd = -1;
        }
    }

    if (client->client_id != 0) {
        server_log_info("Client #" + std::to_string(client->client_id) + " disconnected");
    }
}

// cleanly disconnect and remove a client from server state

void CipherChatServer::relay_chat_message(const std::shared_ptr<ClientContext>& client,
                                          const ChatCipherEnvelope& env,
                                          const std::vector<uint8_t>& payload) {
    if (env.sender_id != client->client_id) {
        server_log_warn("Sender id mismatch, dropping chat message");
        return;
    }
    if (client->current_room != env.room_id) {
        server_log_warn("Sender room mismatch, dropping chat message");
        return;
    }

    std::vector<uint16_t> target_ids;
    {
        std::lock_guard<std::mutex> lock(rooms_mutex_);
        auto it = rooms_.find(env.room_id);
        if (it == rooms_.end()) {
            server_log_warn("Unknown room id for chat message");
            return;
        }
        if (std::find(it->second.members.begin(), it->second.members.end(), client->client_id) ==
            it->second.members.end()) {
            server_log_warn("Client not in room, dropping message");
            return;
        }
        target_ids = it->second.members;
    }

    append_room_history(env.room_id, payload);
    for (uint16_t target_id : target_ids) {
        std::shared_ptr<ClientContext> target;
        {
            std::lock_guard<std::mutex> lock(clients_mutex_);
            auto it = clients_.find(target_id);
            if (it == clients_.end()) {
                continue;
            }
            target = it->second;
        }
        if (!target || !target->active) {
            continue;
        }

        Frame frame{MessageKind::ChatCipher, payload};
        if (!send_frame_to(target, frame)) {
            server_log_warn("Failed to relay message to client #" + std::to_string(target_id));
        }
    }

    server_log_info("Relayed ciphertext room #" + std::to_string(env.room_id) +
                    " from client #" + std::to_string(env.sender_id) +
                    " bytes=" + std::to_string(payload.size()) +
                    " data=" + summarize_hex(payload));
}

// relay an encrypted chat payload to every member in the room

void CipherChatServer::append_room_history(uint16_t room_id, const std::vector<uint8_t>& payload) {
    {
        std::lock_guard<std::mutex> lock(rooms_mutex_);
        auto it = rooms_.find(room_id);
        if (it == rooms_.end()) {
            return;
        }
        it->second.history_payloads.push_back(payload);
        while (it->second.history_payloads.size() > kMaxRoomHistory) {
            it->second.history_payloads.pop_front();
        }
    }

    std::error_code ec;
    std::filesystem::create_directories("logs", ec);
    std::ofstream out("logs/room_" + std::to_string(room_id) + ".log", std::ios::app);
    if (!out) {
        server_log_warn("Unable to write room log for room #" + std::to_string(room_id));
        return;
    }
    auto now = std::chrono::system_clock::now();
    std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm tm_now{};
#if defined(_WIN32)
    localtime_s(&tm_now, &tt);
#else
    localtime_r(&tt, &tm_now);
#endif
    char buffer[32];
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", &tm_now);

    out << buffer << "|" << base64_encode(payload) << '\n';
}

// append ciphertext to room history and persist to a room log file

} // namespace cipherchat

