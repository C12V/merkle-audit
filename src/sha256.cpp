#include "merkle/sha256.hpp"

#include <cstring>
#include <fstream>

namespace merkle {

namespace {

constexpr std::array<std::uint32_t, 64> kRoundConstants = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

constexpr std::uint32_t rotr(std::uint32_t x, std::uint32_t n) noexcept {
    return (x >> n) | (x << (32u - n));
}

std::uint32_t load_be32(const std::uint8_t* p) noexcept {
    return (static_cast<std::uint32_t>(p[0]) << 24) |
           (static_cast<std::uint32_t>(p[1]) << 16) |
           (static_cast<std::uint32_t>(p[2]) << 8) |
           static_cast<std::uint32_t>(p[3]);
}

void store_be32(std::uint8_t* p, std::uint32_t v) noexcept {
    p[0] = static_cast<std::uint8_t>((v >> 24) & 0xffu);
    p[1] = static_cast<std::uint8_t>((v >> 16) & 0xffu);
    p[2] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
    p[3] = static_cast<std::uint8_t>(v & 0xffu);
}

void store_be64(std::uint8_t* p, std::uint64_t v) noexcept {
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<std::uint8_t>((v >> (56 - i * 8)) & 0xffu);
    }
}

int hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

} // namespace

Sha256::Sha256() {
    reset();
}

void Sha256::reset() {
    state_ = {
        0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
        0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u
    };
    bit_len_ = 0;
    buffer_len_ = 0;
}

void Sha256::compress(const std::uint8_t block[64]) {
    std::array<std::uint32_t, 64> w{};
    for (std::size_t i = 0; i < 16; ++i) {
        w[i] = load_be32(block + i * 4);
    }
    for (std::size_t i = 16; i < 64; ++i) {
        std::uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        std::uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    std::uint32_t a = state_[0];
    std::uint32_t b = state_[1];
    std::uint32_t c = state_[2];
    std::uint32_t d = state_[3];
    std::uint32_t e = state_[4];
    std::uint32_t f = state_[5];
    std::uint32_t g = state_[6];
    std::uint32_t h = state_[7];

    for (std::size_t i = 0; i < 64; ++i) {
        std::uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        std::uint32_t ch = (e & f) ^ ((~e) & g);
        std::uint32_t temp1 = h + S1 + ch + kRoundConstants[i] + w[i];
        std::uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        std::uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    state_[0] += a;
    state_[1] += b;
    state_[2] += c;
    state_[3] += d;
    state_[4] += e;
    state_[5] += f;
    state_[6] += g;
    state_[7] += h;
}

void Sha256::update(const std::uint8_t* data, std::size_t len) {
    while (len > 0) {
        std::size_t take = std::min<std::size_t>(len, 64 - buffer_len_);
        std::memcpy(buffer_.data() + buffer_len_, data, take);
        buffer_len_ += take;
        data += take;
        len -= take;
        if (buffer_len_ == 64) {
            compress(buffer_.data());
            bit_len_ += 512;
            buffer_len_ = 0;
        }
    }
}

void Sha256::update(std::string_view data) {
    update(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
}

void Sha256::update_byte(std::uint8_t byte) {
    update(&byte, 1);
}

Digest Sha256::finalize() {
    std::uint64_t total_bits = bit_len_ + static_cast<std::uint64_t>(buffer_len_) * 8;
    update_byte(0x80u);
    while (buffer_len_ != 56) {
        update_byte(0x00u);
    }
    std::uint8_t len_bytes[8];
    store_be64(len_bytes, total_bits);
    update(len_bytes, 8);

    Digest digest{};
    for (std::size_t i = 0; i < 8; ++i) {
        store_be32(digest.data() + i * 4, state_[i]);
    }
    reset();
    return digest;
}

Digest sha256(std::string_view data) {
    Sha256 h;
    h.update(data);
    return h.finalize();
}

Digest sha256_bytes(const std::uint8_t* data, std::size_t len) {
    Sha256 h;
    h.update(data, len);
    return h.finalize();
}

std::optional<Digest> sha256_file(const std::filesystem::path& path, std::uint64_t& out_size) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return std::nullopt;
    }
    Sha256 hasher;
    std::array<char, 65536> buf{};
    std::uint64_t total = 0;
    while (in.read(buf.data(), static_cast<std::streamsize>(buf.size())) || in.gcount() > 0) {
        std::streamsize got = in.gcount();
        hasher.update(reinterpret_cast<const std::uint8_t*>(buf.data()),
                      static_cast<std::size_t>(got));
        total += static_cast<std::uint64_t>(got);
    }
    if (in.bad()) {
        return std::nullopt;
    }
    out_size = total;
    return hasher.finalize();
}

Digest hash_leaf(std::string_view posix_path, const Digest& content_hash) {
    // Domain byte 0x00 plus big-endian path length binds path and content unambiguously.
    Sha256 h;
    h.update_byte(0x00u);
    std::uint8_t len_be[8];
    store_be64(len_be, static_cast<std::uint64_t>(posix_path.size()));
    h.update(len_be, 8);
    h.update(posix_path);
    h.update(content_hash.data(), content_hash.size());
    return h.finalize();
}

Digest hash_node(const Digest& left, const Digest& right) {
    // Domain byte 0x01 prevents second-preimage collisions with 0x00 leaf hashes.
    Sha256 h;
    h.update_byte(0x01u);
    h.update(left.data(), left.size());
    h.update(right.data(), right.size());
    return h.finalize();
}

Digest empty_tree_root() {
    Sha256 h;
    h.update_byte(0x02u);
    return h.finalize();
}

bool constant_time_equal(const Digest& a, const Digest& b) noexcept {
    std::uint8_t diff = 0;
    for (std::size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<std::uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

std::string to_hex(const Digest& digest) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(digest.size() * 2);
    for (std::size_t i = 0; i < digest.size(); ++i) {
        out[i * 2] = kHex[(digest[i] >> 4) & 0x0fu];
        out[i * 2 + 1] = kHex[digest[i] & 0x0fu];
    }
    return out;
}

std::optional<Digest> from_hex(std::string_view hex) {
    if (hex.size() != 64) {
        return std::nullopt;
    }
    Digest digest{};
    for (std::size_t i = 0; i < 32; ++i) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return std::nullopt;
        }
        digest[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return digest;
}

} // namespace merkle
