#include "merkle/manifest.hpp"
#include "merkle/sha256.hpp"
#include "merkle/tree.hpp"

#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

namespace fs = std::filesystem;

struct TestFailure : std::exception {
    std::string message;
    explicit TestFailure(std::string msg) : message(std::move(msg)) {}
    const char* what() const noexcept override { return message.c_str(); }
};

#define CHECK(expr)                                                                    \
    do {                                                                               \
        if (!(expr)) {                                                                 \
            std::ostringstream oss;                                                    \
            oss << __FILE__ << ":" << __LINE__ << ": check failed: " << #expr;         \
            throw TestFailure(oss.str());                                              \
        }                                                                              \
    } while (false)

struct TempDir {
    fs::path path;
    explicit TempDir(const std::string& tag) {
        path = fs::temp_directory_path() / ("merkle_test_" + tag);
        std::error_code ec;
        fs::remove_all(path, ec);
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
    void write(const std::string& rel, const std::string& content) const {
        fs::path full = path / rel;
        fs::create_directories(full.parent_path());
        std::ofstream out(full, std::ios::binary);
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
    }
};

std::vector<merkle::LeafEntry> make_leaves(std::size_t count) {
    std::vector<merkle::LeafEntry> leaves;
    leaves.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        std::string name = "dir/file_" + std::to_string(1000 + i) + ".bin";
        std::string payload = "payload-" + std::to_string(i);
        merkle::Digest ch = merkle::sha256(payload);
        leaves.push_back(merkle::LeafEntry{name, payload.size(), ch, merkle::hash_leaf(name, ch)});
    }
    return leaves;
}

void verify_all_proofs(std::size_t count) {
    auto leaves = make_leaves(count);
    auto tree = merkle::MerkleTree::build_from_leaves(leaves);
    CHECK(tree.file_count() == count);
    for (const auto& leaf : tree.leaves()) {
        auto proof = tree.prove(leaf.path);
        CHECK(proof.has_value());
        CHECK(merkle::MerkleTree::verify_proof(*proof, tree.root()));
    }
    CHECK(!tree.prove("nonexistent/path").has_value());
}

void test_sha256_nist_vectors() {
    CHECK(merkle::to_hex(merkle::sha256("")) ==
          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK(merkle::to_hex(merkle::sha256("abc")) ==
          "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK(merkle::to_hex(merkle::sha256(
              "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")) ==
          "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    CHECK(merkle::to_hex(merkle::sha256(
              "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
              "ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu")) ==
          "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1");

    merkle::Sha256 h;
    std::string chunk(1000, 'a');
    for (int i = 0; i < 1000; ++i) {
        h.update(chunk);
    }
    CHECK(merkle::to_hex(h.finalize()) ==
          "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
}

void test_hex_roundtrip_and_invalid() {
    auto d = merkle::sha256("merkle-audit");
    std::string hex = merkle::to_hex(d);
    auto parsed = merkle::from_hex(hex);
    CHECK(parsed.has_value());
    CHECK(merkle::constant_time_equal(d, *parsed));
    CHECK(!merkle::from_hex("abcd").has_value());
    CHECK(!merkle::from_hex(std::string(64, 'z')).has_value());
}

void test_domain_separation() {
    auto h1 = merkle::sha256("left");
    auto h2 = merkle::sha256("right");
    auto node = merkle::hash_node(h1, h2);
    auto leaf = merkle::hash_leaf("left", h2);
    auto empty = merkle::empty_tree_root();

    std::string raw_node;
    raw_node.push_back('\x01');
    raw_node.append(reinterpret_cast<const char*>(h1.data()), h1.size());
    raw_node.append(reinterpret_cast<const char*>(h2.data()), h2.size());
    CHECK(merkle::constant_time_equal(node, merkle::sha256(raw_node)));

    CHECK(!merkle::constant_time_equal(node, leaf));
    CHECK(!merkle::constant_time_equal(leaf, empty));
    CHECK(!merkle::constant_time_equal(node, empty));

    std::string fake_leaf_payload;
    fake_leaf_payload.push_back('\x01');
    fake_leaf_payload.append(reinterpret_cast<const char*>(h1.data()), h1.size());
    CHECK(!merkle::constant_time_equal(node, merkle::hash_leaf(fake_leaf_payload, h2)));
}

void test_path_length_ambiguity_resistance() {
    auto h = merkle::sha256("same-content");
    auto a = merkle::hash_leaf("a/b", h);
    auto b = merkle::hash_leaf("ab", h);
    auto c = merkle::hash_leaf("a/bc", h);
    CHECK(!merkle::constant_time_equal(a, b));
    CHECK(!merkle::constant_time_equal(a, c));
}

void test_empty_directory_tree() {
    TempDir tmp("empty");
    std::string err;
    auto tree = merkle::MerkleTree::build_from_directory(tmp.path, err, 2);
    CHECK(tree.has_value());
    CHECK(tree->empty());
    CHECK(tree->file_count() == 0);
    CHECK(merkle::constant_time_equal(tree->root(), merkle::empty_tree_root()));
    CHECK(!tree->prove("a").has_value());
}

void test_root_determinism_regardless_of_input_order() {
    auto leaves_a = make_leaves(12);
    std::vector<merkle::LeafEntry> leaves_b(leaves_a.rbegin(), leaves_a.rend());
    auto tree_a = merkle::MerkleTree::build_from_leaves(leaves_a);
    auto tree_b = merkle::MerkleTree::build_from_leaves(leaves_b);
    CHECK(merkle::constant_time_equal(tree_a.root(), tree_b.root()));
}

void test_tree_1_leaf() { verify_all_proofs(1); }
void test_tree_2_leaves() { verify_all_proofs(2); }
void test_tree_3_leaves_odd() { verify_all_proofs(3); }
void test_tree_7_leaves_odd() { verify_all_proofs(7); }

void test_tree_100_leaves_and_parallel_match() {
    verify_all_proofs(100);

    TempDir tmp("parallel100");
    for (int i = 0; i < 100; ++i) {
        tmp.write("sub" + std::to_string(i % 5) + "/item_" + std::to_string(i) + ".dat",
                  "data-block-" + std::to_string(i));
    }
    std::string err;
    auto t1 = merkle::MerkleTree::build_from_directory(tmp.path, err, 1);
    auto t4 = merkle::MerkleTree::build_from_directory(tmp.path, err, 4);
    CHECK(t1.has_value() && t4.has_value());
    CHECK(t1->file_count() == 100);
    CHECK(merkle::constant_time_equal(t1->root(), t4->root()));
}

void test_verify_detects_single_bit_tamper() {
    TempDir tmp("tamper");
    tmp.write("a.txt", "release-binary-v1");
    tmp.write("b.txt", "checksums-file");

    std::string err;
    auto base = merkle::MerkleTree::build_from_directory(tmp.path, err, 2);
    CHECK(base.has_value());

    tmp.write("a.txt", "release-binary-v0");
    auto tampered = merkle::MerkleTree::build_from_directory(tmp.path, err, 2);
    CHECK(tampered.has_value());
    CHECK(!merkle::constant_time_equal(base->root(), tampered->root()));

    auto diff = merkle::MerkleTree::diff(*base, *tampered);
    CHECK(diff.added.empty());
    CHECK(diff.removed.empty());
    CHECK(diff.modified.size() == 1 && diff.modified[0] == "a.txt");
}

void test_verify_detects_added_and_removed() {
    TempDir tmp("addrem");
    tmp.write("keep.txt", "same");
    tmp.write("drop.txt", "gone");

    std::string err;
    auto base = merkle::MerkleTree::build_from_directory(tmp.path, err, 1);
    CHECK(base.has_value());

    fs::remove(tmp.path / "drop.txt");
    tmp.write("new.txt", "added");

    auto after = merkle::MerkleTree::build_from_directory(tmp.path, err, 1);
    CHECK(after.has_value());
    auto diff = merkle::MerkleTree::diff(*base, *after);
    CHECK(diff.added.size() == 1 && diff.added[0] == "new.txt");
    CHECK(diff.removed.size() == 1 && diff.removed[0] == "drop.txt");
    CHECK(diff.modified.empty());
}

void test_diff_combined_changes() {
    auto l1 = make_leaves(5);
    auto l2 = l1;
    l2.erase(l2.begin());
    l2[1].content_hash[0] ^= 0x01u;
    merkle::Digest extra_h = merkle::sha256("extra");
    l2.push_back(merkle::LeafEntry{"z/new.bin", 5, extra_h, merkle::hash_leaf("z/new.bin", extra_h)});

    auto base = merkle::MerkleTree::build_from_leaves(l1);
    auto target = merkle::MerkleTree::build_from_leaves(l2);
    auto diff = merkle::MerkleTree::diff(base, target);

    CHECK(diff.removed.size() == 1 && diff.removed[0] == l1[0].path);
    CHECK(diff.modified.size() == 1 && diff.modified[0] == l1[2].path);
    CHECK(diff.added.size() == 1 && diff.added[0] == "z/new.bin");
}

void test_diff_identical() {
    auto tree = merkle::MerkleTree::build_from_leaves(make_leaves(6));
    auto diff = merkle::MerkleTree::diff(tree, tree);
    CHECK(diff.identical());
}

void test_proof_rejects_tampered_content_bit() {
    auto tree = merkle::MerkleTree::build_from_leaves(make_leaves(7));
    auto proof = tree.prove(tree.leaves()[3].path);
    CHECK(proof.has_value());

    proof->content_hash[31] ^= 0x01u;
    CHECK(!merkle::MerkleTree::verify_proof(*proof, tree.root()));
    proof->leaf_hash = merkle::hash_leaf(proof->path, proof->content_hash);
    CHECK(!merkle::MerkleTree::verify_proof(*proof, tree.root()));
}

void test_proof_rejects_tampered_path() {
    auto tree = merkle::MerkleTree::build_from_leaves(make_leaves(7));
    auto proof = tree.prove(tree.leaves()[2].path);
    CHECK(proof.has_value());

    proof->path = "evil/renamed.bin";
    CHECK(!merkle::MerkleTree::verify_proof(*proof, tree.root()));
    proof->leaf_hash = merkle::hash_leaf(proof->path, proof->content_hash);
    CHECK(!merkle::MerkleTree::verify_proof(*proof, tree.root()));
}

void test_proof_rejects_tampered_sibling_and_direction() {
    auto tree = merkle::MerkleTree::build_from_leaves(make_leaves(7));
    auto proof = tree.prove(tree.leaves()[1].path);
    CHECK(proof.has_value());
    CHECK(!proof->steps.empty());

    auto bad_hash = *proof;
    bad_hash.steps[0].sibling[0] ^= 0x01u;
    CHECK(!merkle::MerkleTree::verify_proof(bad_hash, tree.root()));

    auto bad_dir = *proof;
    bad_dir.steps[0].is_left = !bad_dir.steps[0].is_left;
    CHECK(!merkle::MerkleTree::verify_proof(bad_dir, tree.root()));
}

void test_proof_rejects_wrong_root() {
    auto tree = merkle::MerkleTree::build_from_leaves(make_leaves(5));
    auto proof = tree.prove(tree.leaves()[0].path);
    CHECK(proof.has_value());
    auto wrong_root = tree.root();
    wrong_root[0] ^= 0x80u;
    CHECK(!merkle::MerkleTree::verify_proof(*proof, wrong_root));
}

void test_manifest_roundtrip_special_chars() {
    std::vector<merkle::LeafEntry> leaves;
    auto h1 = merkle::sha256("one");
    auto h2 = merkle::sha256("two");
    leaves.push_back(merkle::LeafEntry{"dir/quote\"name\\1.txt", 3, h1, merkle::hash_leaf("dir/quote\"name\\1.txt", h1)});
    leaves.push_back(merkle::LeafEntry{"dir/relatorio_café.txt", 3, h2, merkle::hash_leaf("dir/relatorio_café.txt", h2)});

    auto orig = merkle::MerkleTree::build_from_leaves(leaves);
    std::string json = merkle::serialize_manifest(orig);

    std::string err;
    auto reloaded = merkle::parse_manifest(json, err);
    CHECK(reloaded.has_value());
    CHECK(reloaded->file_count() == 2);
    CHECK(merkle::constant_time_equal(orig.root(), reloaded->root()));
}

void test_manifest_rejects_tampered_root_or_leaf() {
    auto orig = merkle::MerkleTree::build_from_leaves(make_leaves(3));
    std::string json = merkle::serialize_manifest(orig);

    std::string root_hex = merkle::to_hex(orig.root());
    std::string fake_hex = root_hex;
    fake_hex[0] = (fake_hex[0] == 'a') ? 'b' : 'a';
    std::string bad_root_json = json;
    auto pos = bad_root_json.find(root_hex);
    CHECK(pos != std::string::npos);
    bad_root_json.replace(pos, root_hex.size(), fake_hex);

    std::string err;
    CHECK(!merkle::parse_manifest(bad_root_json, err).has_value());

    std::string leaf_hex = merkle::to_hex(orig.leaves()[0].leaf_hash);
    std::string fake_leaf = leaf_hex;
    fake_leaf[0] = (fake_leaf[0] == '0') ? '1' : '0';
    std::string bad_leaf_json = json;
    auto lpos = bad_leaf_json.find(leaf_hex);
    CHECK(lpos != std::string::npos);
    bad_leaf_json.replace(lpos, leaf_hex.size(), fake_leaf);
    CHECK(!merkle::parse_manifest(bad_leaf_json, err).has_value());
}

void test_proof_json_roundtrip() {
    auto tree = merkle::MerkleTree::build_from_leaves(make_leaves(9));
    auto proof = tree.prove(tree.leaves()[4].path);
    CHECK(proof.has_value());

    std::string json = merkle::serialize_proof(*proof);
    std::string err;
    auto reloaded = merkle::parse_proof(json, err);
    CHECK(reloaded.has_value());
    CHECK(merkle::MerkleTree::verify_proof(*reloaded, tree.root()));
}

void test_seal_excludes_manifest_inside_dir() {
    TempDir tmp("selfexclude");
    tmp.write("app.bin", "artifact-bytes");
    tmp.write("SHA256SUMS", "sums");
    fs::path manifest_path = tmp.path / ".merkle";

    std::string err;
    auto first = merkle::MerkleTree::build_from_directory(tmp.path, err, 2, manifest_path);
    CHECK(first.has_value());
    CHECK(first->file_count() == 2);
    CHECK(merkle::write_manifest(manifest_path, *first, err));

    auto second = merkle::MerkleTree::build_from_directory(tmp.path, err, 2, manifest_path);
    CHECK(second.has_value());
    CHECK(second->file_count() == 2);
    CHECK(merkle::constant_time_equal(first->root(), second->root()));
}

} // namespace

int main() {
    struct Case {
        const char* name;
        std::function<void()> fn;
    };

    const std::vector<Case> cases = {
        {"sha256_nist_vectors", test_sha256_nist_vectors},
        {"hex_roundtrip_and_invalid", test_hex_roundtrip_and_invalid},
        {"domain_separation", test_domain_separation},
        {"path_length_ambiguity_resistance", test_path_length_ambiguity_resistance},
        {"empty_directory_tree", test_empty_directory_tree},
        {"root_determinism_regardless_of_input_order", test_root_determinism_regardless_of_input_order},
        {"tree_1_leaf", test_tree_1_leaf},
        {"tree_2_leaves", test_tree_2_leaves},
        {"tree_3_leaves_odd", test_tree_3_leaves_odd},
        {"tree_7_leaves_odd", test_tree_7_leaves_odd},
        {"tree_100_leaves_and_parallel_match", test_tree_100_leaves_and_parallel_match},
        {"verify_detects_single_bit_tamper", test_verify_detects_single_bit_tamper},
        {"verify_detects_added_and_removed", test_verify_detects_added_and_removed},
        {"diff_combined_changes", test_diff_combined_changes},
        {"diff_identical", test_diff_identical},
        {"proof_rejects_tampered_content_bit", test_proof_rejects_tampered_content_bit},
        {"proof_rejects_tampered_path", test_proof_rejects_tampered_path},
        {"proof_rejects_tampered_sibling_and_direction", test_proof_rejects_tampered_sibling_and_direction},
        {"proof_rejects_wrong_root", test_proof_rejects_wrong_root},
        {"manifest_roundtrip_special_chars", test_manifest_roundtrip_special_chars},
        {"manifest_rejects_tampered_root_or_leaf", test_manifest_rejects_tampered_root_or_leaf},
        {"proof_json_roundtrip", test_proof_json_roundtrip},
        {"seal_excludes_manifest_inside_dir", test_seal_excludes_manifest_inside_dir},
    };

    int passed = 0;
    int failed = 0;
    for (const auto& c : cases) {
        try {
            c.fn();
            std::cout << "[PASS] " << c.name << "\n";
            ++passed;
        } catch (const std::exception& e) {
            std::cerr << "[FAIL] " << c.name << ": " << e.what() << "\n";
            ++failed;
        }
    }

    std::cout << "Total: " << passed << " passed, " << failed << " failed\n";
    return failed == 0 ? 0 : 1;
}
