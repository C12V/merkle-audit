#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace merkle {

using Digest = std::array<std::uint8_t, 32>;

class Sha256 {
public:
    Sha256();

    void reset();
    void update(const std::uint8_t* data, std::size_t len);
    void update(std::string_view data);
    void update_byte(std::uint8_t byte);
    Digest finalize();

private:
    void compress(const std::uint8_t block[64]);

    std::array<std::uint32_t, 8> state_{};
    std::array<std::uint8_t, 64> buffer_{};
    std::uint64_t bit_len_ = 0;
    std::size_t buffer_len_ = 0;
};

Digest sha256(std::string_view data);
Digest sha256_bytes(const std::uint8_t* data, std::size_t len);
std::optional<Digest> sha256_file(const std::filesystem::path& path, std::uint64_t& out_size);

Digest hash_leaf(std::string_view posix_path, const Digest& content_hash);
Digest hash_node(const Digest& left, const Digest& right);
Digest empty_tree_root();

bool constant_time_equal(const Digest& a, const Digest& b) noexcept;
std::string to_hex(const Digest& digest);
std::optional<Digest> from_hex(std::string_view hex);

} // namespace merkle
