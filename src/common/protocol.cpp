/*
 * CipherChat - protocol helpers implementation
 */

#include "protocol.hpp"

#include "utils.hpp"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <stdexcept>

namespace cipherchat {

namespace {
constexpr std::size_t kControlNonceSize = 12;
constexpr std::size_t kControlTagSize = 16;
constexpr std::size_t kChatHeaderSize = 4; // room_id (2) + sender_id (2)
constexpr uint32_t kMaxFramePayload = 1u << 20; // 1 MiB cap to avoid huge allocations

bool send_all(int fd, const uint8_t* data, std::size_t len) {
    // loop until all bytes are written
    std::size_t total = 0;
    // keep calling send() until complete or an error occurs
    while (total < len) {
        ssize_t written = ::send(fd, data + total, len - total, MSG_NOSIGNAL);
        if (written < 0 && errno == EINTR) {
            continue;
        }
        // on error/peer close, indicate failure
        if (written <= 0) {
            return false;
        }
        total += static_cast<std::size_t>(written);
    }
    return true;
}

bool recv_all(int fd, uint8_t* data, std::size_t len) {
    // read exactly `len` bytes or fail
    std::size_t total = 0;
    // use recv with MSG_WAITALL to block until requested bytes arrive
    while (total < len) {
        ssize_t read_bytes = ::recv(fd, data + total, len - total, MSG_WAITALL);
        if (read_bytes < 0 && errno == EINTR) {
            continue;
        }
        // 0 or negative means connection closed or error
        if (read_bytes <= 0) {
            return false;
        }
        total += static_cast<std::size_t>(read_bytes);
    }
    return true;
}
} // namespace

bool send_frame(int socket_fd, const Frame& frame) {
    // write a single framed message: kind(1) + length(4) + payload
    uint8_t header[5];
    // frame kind byte
    header[0] = static_cast<uint8_t>(frame.kind);
    // payload length in network order
    uint32_t len = htonl(static_cast<uint32_t>(frame.payload.size()));
    std::memcpy(header + 1, &len, sizeof(uint32_t));

    // send header first
    if (!send_all(socket_fd, header, sizeof(header))) {
        return false;
    }
    // then payload if present
    if (!frame.payload.empty()) {
        return send_all(socket_fd, frame.payload.data(), frame.payload.size());
    }
    return true;
}

std::optional<Frame> receive_frame(int socket_fd) {
    // read header then payload and return assembled Frame
    uint8_t header[5];
    if (!recv_all(socket_fd, header, sizeof(header))) {
        return std::nullopt;
    }
    MessageKind kind = static_cast<MessageKind>(header[0]);
    uint32_t len = 0;
    std::memcpy(&len, header + 1, sizeof(uint32_t));
    len = ntohl(len);
    // reject oversized frames instead of allocating attacker-controlled sizes
    if (len > kMaxFramePayload) {
        return std::nullopt;
    }

    Frame frame;
    frame.kind = kind;
    frame.payload.resize(len);
    // read payload bytes if length > 0
    if (len > 0) {
        if (!recv_all(socket_fd, frame.payload.data(), len)) {
            return std::nullopt;
        }
    }
    return frame;
}

std::vector<uint8_t> pack_control_payload(const std::vector<uint8_t>& nonce,
                                          const std::vector<uint8_t>& ciphertext,
                                          const std::vector<uint8_t>& tag) {
    // validate sizes and concatenate nonce|ciphertext|tag
    if (nonce.size() != kControlNonceSize || tag.size() != kControlTagSize) {
        throw std::invalid_argument("pack_control_payload: invalid nonce/tag size");
    }
    std::vector<uint8_t> payload;
    // reserve enough space for efficiency
    payload.reserve(nonce.size() + ciphertext.size() + tag.size());
    // append pieces in order expected by unpacker
    payload.insert(payload.end(), nonce.begin(), nonce.end());
    payload.insert(payload.end(), ciphertext.begin(), ciphertext.end());
    payload.insert(payload.end(), tag.begin(), tag.end());
    return payload;
}

bool unpack_control_payload(const std::vector<uint8_t>& payload,
                            std::vector<uint8_t>& nonce,
                            std::vector<uint8_t>& ciphertext,
                            std::vector<uint8_t>& tag) {
    // ensure payload is at least nonce+tag long
    if (payload.size() < kControlNonceSize + kControlTagSize) {
        return false;
    }
    // extract nonce from front
    nonce.assign(payload.begin(), payload.begin() + kControlNonceSize);
    // extract tag from tail
    tag.assign(payload.end() - kControlTagSize, payload.end());
    // ciphertext is the middle segment
    ciphertext.assign(payload.begin() + kControlNonceSize, payload.end() - kControlTagSize);
    return true;
}

std::vector<uint8_t> pack_chat_envelope(const ChatCipherEnvelope& env) {
    // pack header (room+sender) then nonce|ciphertext|tag
    if (env.nonce.size() != kControlNonceSize || env.tag.size() != kControlTagSize) {
        throw std::invalid_argument("pack_chat_envelope: invalid nonce/tag size");
    }
    std::vector<uint8_t> payload;
    payload.reserve(kChatHeaderSize + env.nonce.size() + env.ciphertext.size() + env.tag.size());

    // room and sender as big-endian (network order) 16-bit
    payload.push_back(static_cast<uint8_t>((env.room_id >> 8) & 0xFF));
    payload.push_back(static_cast<uint8_t>(env.room_id & 0xFF));
    payload.push_back(static_cast<uint8_t>((env.sender_id >> 8) & 0xFF));
    payload.push_back(static_cast<uint8_t>(env.sender_id & 0xFF));

    // append crypto payload pieces
    payload.insert(payload.end(), env.nonce.begin(), env.nonce.end());
    payload.insert(payload.end(), env.ciphertext.begin(), env.ciphertext.end());
    payload.insert(payload.end(), env.tag.begin(), env.tag.end());
    return payload;
}

std::optional<ChatCipherEnvelope> unpack_chat_envelope(const std::vector<uint8_t>& payload) {
    // ensure payload is big enough for header + nonce + tag
    if (payload.size() < kChatHeaderSize + kControlNonceSize + kControlTagSize) {
        return std::nullopt;
    }
    ChatCipherEnvelope env;
    // header fields are big-endian
    env.room_id = static_cast<uint16_t>(payload[0] << 8 | payload[1]);
    env.sender_id = static_cast<uint16_t>(payload[2] << 8 | payload[3]);

    auto nonce_begin = payload.begin() + kChatHeaderSize;
    auto nonce_end = nonce_begin + kControlNonceSize;
    // copy nonce
    env.nonce.assign(nonce_begin, nonce_end);

    // tag sits at the end
    auto tag_begin = payload.end() - kControlTagSize;
    env.tag.assign(tag_begin, payload.end());

    // ciphertext is the middle slice
    env.ciphertext.assign(nonce_end, tag_begin);
    return env;
}

} // namespace cipherchat

