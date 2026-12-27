#include "merkle/manifest.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <sstream>
#include <string>
#include <string_view>

namespace {

namespace fs = std::filesystem;

void print_usage() {
    std::cout
        << "Usage:\n"
        << "  merkle-audit seal <dir> [-o <manifest>] [--threads <n>]\n"
        << "  merkle-audit verify <dir> [-m <manifest>] [--threads <n>]\n"
        << "  merkle-audit diff <base_dir_or_manifest> <target_dir_or_manifest> [--json] [--threads <n>]\n"
        << "  merkle-audit prove <dir_or_manifest> <posix_path> [-o <proof>] [--threads <n>]\n"
        << "  merkle-audit check-proof <proof_or_-> --root <sha256_hex>\n";
}

bool parse_size(const char* text, std::size_t& out) {
    char* end = nullptr;
    unsigned long long val = std::strtoull(text, &end, 10);
    if (end == text || *end != '\0') {
        return false;
    }
    out = static_cast<std::size_t>(val);
    return true;
}

std::optional<merkle::MerkleTree> load_tree(
    const fs::path& path,
    std::size_t threads,
    std::string& error) {
    std::error_code ec;
    if (fs::is_directory(path, ec)) {
        return merkle::MerkleTree::build_from_directory(path, error, threads);
    }
    if (fs::is_regular_file(path, ec)) {
        return merkle::read_manifest(path, error);
    }
    error = "Path does not exist: " + path.string();
    return std::nullopt;
}

void print_diff_text(const merkle::TreeDiff& diff) {
    for (const auto& p : diff.added) {
        std::cout << "+ " << p << "\n";
    }
    for (const auto& p : diff.removed) {
        std::cout << "- " << p << "\n";
    }
    for (const auto& p : diff.modified) {
        std::cout << "~ " << p << "\n";
    }
}

int cmd_seal(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "Usage: merkle-audit seal <dir> [-o <manifest>] [--threads <n>]\n";
        return 2;
    }
    fs::path dir = argv[2];
    fs::path out_path = dir / ".merkle";
    std::size_t threads = 0;

    for (int i = 3; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if ((arg == "-o" || arg == "--output") && i + 1 < argc) {
            out_path = argv[++i];
        } else if (arg == "--threads" && i + 1 < argc) {
            if (!parse_size(argv[++i], threads)) {
                std::cerr << "Invalid --threads value\n";
                return 2;
            }
        } else {
            std::cerr << "Unknown option: " << arg << "\n";
            return 2;
        }
    }

    std::string error;
    auto tree = merkle::MerkleTree::build_from_directory(dir, error, threads, out_path);
    if (!tree.has_value()) {
        std::cerr << error << "\n";
        return 2;
    }
    if (!merkle::write_manifest(out_path, *tree, error)) {
        std::cerr << error << "\n";
        return 2;
    }
    std::cout << "root=" << merkle::to_hex(tree->root())
              << " files=" << tree->file_count()
              << " manifest=" << out_path.generic_string() << "\n";
    return 0;
}

int cmd_verify(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "Usage: merkle-audit verify <dir> [-m <manifest>] [--threads <n>]\n";
        return 2;
    }
    fs::path dir = argv[2];
    fs::path manifest_path = dir / ".merkle";
    std::size_t threads = 0;

    for (int i = 3; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if ((arg == "-m" || arg == "--manifest") && i + 1 < argc) {
            manifest_path = argv[++i];
        } else if (arg == "--threads" && i + 1 < argc) {
            if (!parse_size(argv[++i], threads)) {
                std::cerr << "Invalid --threads value\n";
                return 2;
            }
        } else {
            std::cerr << "Unknown option: " << arg << "\n";
            return 2;
        }
    }

    std::string error;
    auto expected = merkle::read_manifest(manifest_path, error);
    if (!expected.has_value()) {
        std::cerr << "Manifest error: " << error << "\n";
        return 2;
    }
    auto actual = merkle::MerkleTree::build_from_directory(dir, error, threads, manifest_path);
    if (!actual.has_value()) {
        std::cerr << error << "\n";
        return 2;
    }

    if (merkle::constant_time_equal(expected->root(), actual->root())) {
        std::cout << "OK root=" << merkle::to_hex(actual->root())
                  << " files=" << actual->file_count() << "\n";
        return 0;
    }

    auto diff = merkle::MerkleTree::diff(*expected, *actual);
    std::cerr << "MISMATCH expected=" << merkle::to_hex(expected->root())
              << " actual=" << merkle::to_hex(actual->root()) << "\n";
    print_diff_text(diff);
    return 1;
}

int cmd_diff(int argc, char** argv) {
    if (argc < 4) {
        std::cerr << "Usage: merkle-audit diff <base> <target> [--json] [--threads <n>]\n";
        return 2;
    }
    fs::path base_path = argv[2];
    fs::path target_path = argv[3];
    bool json = false;
    std::size_t threads = 0;

    for (int i = 4; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if (arg == "--json") {
            json = true;
        } else if (arg == "--threads" && i + 1 < argc) {
            if (!parse_size(argv[++i], threads)) {
                std::cerr << "Invalid --threads value\n";
                return 2;
            }
        } else {
            std::cerr << "Unknown option: " << arg << "\n";
            return 2;
        }
    }

    std::string error;
    auto base = load_tree(base_path, threads, error);
    if (!base.has_value()) {
        std::cerr << error << "\n";
        return 2;
    }
    auto target = load_tree(target_path, threads, error);
    if (!target.has_value()) {
        std::cerr << error << "\n";
        return 2;
    }

    auto diff = merkle::MerkleTree::diff(*base, *target);
    if (json) {
        std::cout << merkle::serialize_diff_json(diff);
    } else if (diff.identical()) {
        std::cout << "IDENTICAL root=" << merkle::to_hex(base->root()) << "\n";
    } else {
        print_diff_text(diff);
    }
    return diff.identical() ? 0 : 1;
}

int cmd_prove(int argc, char** argv) {
    if (argc < 4) {
        std::cerr << "Usage: merkle-audit prove <dir_or_manifest> <posix_path> [-o <proof>] [--threads <n>]\n";
        return 2;
    }
    fs::path source = argv[2];
    std::string target_rel = argv[3];
    fs::path out_path;
    std::size_t threads = 0;

    for (int i = 4; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if ((arg == "-o" || arg == "--output") && i + 1 < argc) {
            out_path = argv[++i];
        } else if (arg == "--threads" && i + 1 < argc) {
            if (!parse_size(argv[++i], threads)) {
                std::cerr << "Invalid --threads value\n";
                return 2;
            }
        } else {
            std::cerr << "Unknown option: " << arg << "\n";
            return 2;
        }
    }

    std::string error;
    auto tree = load_tree(source, threads, error);
    if (!tree.has_value()) {
        std::cerr << error << "\n";
        return 2;
    }
    auto proof = tree->prove(target_rel);
    if (!proof.has_value()) {
        std::cerr << "Path not found in tree: " << target_rel << "\n";
        return 1;
    }

    if (!out_path.empty()) {
        if (!merkle::write_proof(out_path, *proof, error)) {
            std::cerr << error << "\n";
            return 2;
        }
        std::cout << "proof=" << out_path.generic_string()
                  << " root=" << merkle::to_hex(proof->root)
                  << " steps=" << proof->steps.size() << "\n";
    } else {
        std::cout << merkle::serialize_proof(*proof);
    }
    return 0;
}

int cmd_check_proof(int argc, char** argv) {
    if (argc < 3) {
        std::cerr << "Usage: merkle-audit check-proof <proof_or_-> --root <sha256_hex>\n";
        return 2;
    }
    std::string_view proof_arg(argv[2]);
    std::string root_hex;

    for (int i = 3; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if (arg == "--root" && i + 1 < argc) {
            root_hex = argv[++i];
        } else {
            std::cerr << "Unknown option: " << arg << "\n";
            return 2;
        }
    }
    if (root_hex.empty()) {
        std::cerr << "Missing required --root <sha256_hex>\n";
        return 2;
    }
    auto expected_root = merkle::from_hex(root_hex);
    if (!expected_root.has_value()) {
        std::cerr << "Invalid root hash hex\n";
        return 2;
    }

    std::string error;
    std::optional<merkle::InclusionProof> proof;
    if (proof_arg == "-") {
        std::ostringstream oss;
        oss << std::cin.rdbuf();
        proof = merkle::parse_proof(oss.str(), error);
    } else {
        proof = merkle::read_proof(fs::path(proof_arg), error);
    }
    if (!proof.has_value()) {
        std::cerr << "Invalid proof: " << error << "\n";
        return 2;
    }

    if (merkle::MerkleTree::verify_proof(*proof, *expected_root)) {
        std::cout << "VALID path=" << proof->path
                  << " root=" << merkle::to_hex(*expected_root) << "\n";
        return 0;
    }
    std::cerr << "INVALID proof for path=" << proof->path << "\n";
    return 1;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage();
        return 2;
    }
    std::string_view cmd(argv[1]);
    if (cmd == "--help" || cmd == "-h") {
        print_usage();
        return 0;
    }
    if (cmd == "seal") return cmd_seal(argc, argv);
    if (cmd == "verify") return cmd_verify(argc, argv);
    if (cmd == "diff") return cmd_diff(argc, argv);
    if (cmd == "prove") return cmd_prove(argc, argv);
    if (cmd == "check-proof") return cmd_check_proof(argc, argv);

    std::cerr << "Unknown command: " << cmd << "\n";
    print_usage();
    return 2;
}
