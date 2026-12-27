#pragma once

#include "merkle/tree.hpp"

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace merkle {

std::string serialize_manifest(const MerkleTree& tree);
std::optional<MerkleTree> parse_manifest(std::string_view json, std::string& error);
bool write_manifest(const std::filesystem::path& path, const MerkleTree& tree, std::string& error);
std::optional<MerkleTree> read_manifest(const std::filesystem::path& path, std::string& error);

std::string serialize_proof(const InclusionProof& proof);
std::optional<InclusionProof> parse_proof(std::string_view json, std::string& error);
bool write_proof(const std::filesystem::path& path, const InclusionProof& proof, std::string& error);
std::optional<InclusionProof> read_proof(const std::filesystem::path& path, std::string& error);

std::string serialize_diff_json(const TreeDiff& diff);

} // namespace merkle
