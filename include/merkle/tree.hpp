#pragma once

#include "merkle/sha256.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace merkle {

struct LeafEntry {
    std::string path;
    std::uint64_t size = 0;
    Digest content_hash{};
    Digest leaf_hash{};
};

struct ProofStep {
    Digest sibling{};
    bool is_left = false;
};

struct InclusionProof {
    std::string path;
    std::uint64_t size = 0;
    Digest content_hash{};
    Digest leaf_hash{};
    std::vector<ProofStep> steps;
    Digest root{};
};

struct TreeDiff {
    std::vector<std::string> added;
    std::vector<std::string> removed;
    std::vector<std::string> modified;

    bool identical() const noexcept {
        return added.empty() && removed.empty() && modified.empty();
    }
};

class MerkleTree {
public:
    MerkleTree();

    static std::optional<MerkleTree> build_from_directory(
        const std::filesystem::path& dir,
        std::string& error,
        std::size_t threads = 0,
        const std::filesystem::path& exclude_path = {});

    static MerkleTree build_from_leaves(std::vector<LeafEntry> leaves);

    const Digest& root() const noexcept { return root_; }
    const std::vector<LeafEntry>& leaves() const noexcept { return leaves_; }
    std::size_t file_count() const noexcept { return leaves_.size(); }
    bool empty() const noexcept { return leaves_.empty(); }

    std::optional<InclusionProof> prove(std::string_view posix_path) const;
    static bool verify_proof(const InclusionProof& proof, const Digest& expected_root);
    static TreeDiff diff(const MerkleTree& base, const MerkleTree& target);

private:
    void compute_levels();

    std::vector<LeafEntry> leaves_;
    std::vector<std::vector<Digest>> levels_;
    Digest root_{};
};

} // namespace merkle
