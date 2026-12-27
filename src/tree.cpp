#include "merkle/tree.hpp"

#include <algorithm>
#include <atomic>
#include <thread>

namespace merkle {

namespace {

namespace fs = std::filesystem;

bool same_canonical_path(const fs::path& a, const fs::path& b) {
    if (a.empty() || b.empty()) {
        return false;
    }
    std::error_code ec1, ec2;
    fs::path ca = fs::weakly_canonical(a, ec1);
    fs::path cb = fs::weakly_canonical(b, ec2);
    if (ec1 || ec2) {
        return false;
    }
    return ca == cb;
}

} // namespace

MerkleTree::MerkleTree() : root_(empty_tree_root()) {}

void MerkleTree::compute_levels() {
    levels_.clear();
    if (leaves_.empty()) {
        root_ = empty_tree_root();
        return;
    }

    std::vector<Digest> base;
    base.reserve(leaves_.size());
    for (const LeafEntry& leaf : leaves_) {
        base.push_back(leaf.leaf_hash);
    }
    levels_.push_back(std::move(base));

    while (levels_.back().size() > 1) {
        const std::vector<Digest>& cur = levels_.back();
        std::vector<Digest> next;
        next.reserve((cur.size() + 1) / 2);

        for (std::size_t i = 0; i + 1 < cur.size(); i += 2) {
            next.push_back(hash_node(cur[i], cur[i + 1]));
        }
        // Promote an unpaired trailing node without duplicating it to avoid CVE-2012-2459 ambiguity.
        if ((cur.size() & 1u) != 0) {
            next.push_back(cur.back());
        }
        levels_.push_back(std::move(next));
    }

    root_ = levels_.back().front();
}

MerkleTree MerkleTree::build_from_leaves(std::vector<LeafEntry> leaves) {
    MerkleTree tree;
    std::sort(leaves.begin(), leaves.end(), [](const LeafEntry& a, const LeafEntry& b) {
        return a.path < b.path;
    });
    for (LeafEntry& leaf : leaves) {
        leaf.leaf_hash = hash_leaf(leaf.path, leaf.content_hash);
    }
    tree.leaves_ = std::move(leaves);
    tree.compute_levels();
    return tree;
}

std::optional<MerkleTree> MerkleTree::build_from_directory(
    const fs::path& dir,
    std::string& error,
    std::size_t threads,
    const fs::path& exclude_path) {
    std::error_code ec;
    if (!fs::exists(dir, ec) || !fs::is_directory(dir, ec)) {
        error = "Directory does not exist: " + dir.string();
        return std::nullopt;
    }

    struct FileTask {
        fs::path abs_path;
        std::string posix_rel;
    };
    std::vector<FileTask> tasks;

    fs::recursive_directory_iterator it(dir, fs::directory_options::skip_permission_denied, ec);
    fs::recursive_directory_iterator end;
    for (; !ec && it != end; it.increment(ec)) {
        std::error_code st_ec;
        if (it->is_symlink(st_ec)) {
            it.disable_recursion_pending();
            continue;
        }
        if (!it->is_regular_file(st_ec)) {
            continue;
        }
        const fs::path& p = it->path();
        if (!exclude_path.empty() && same_canonical_path(p, exclude_path)) {
            continue;
        }
        std::error_code rel_ec;
        fs::path rel = fs::relative(p, dir, rel_ec);
        if (rel_ec) {
            error = "Failed to compute relative path for: " + p.string();
            return std::nullopt;
        }
        tasks.push_back({p, rel.generic_string()});
    }
    if (ec) {
        error = "Traversal failed: " + ec.message();
        return std::nullopt;
    }

    std::sort(tasks.begin(), tasks.end(), [](const FileTask& a, const FileTask& b) {
        return a.posix_rel < b.posix_rel;
    });

    std::vector<LeafEntry> leaves(tasks.size());
    std::size_t worker_count = threads;
    if (worker_count == 0) {
        unsigned hw = std::thread::hardware_concurrency();
        worker_count = (hw == 0) ? 1 : hw;
    }
    worker_count = std::min(worker_count, std::max<std::size_t>(1, tasks.size()));

    std::atomic<std::size_t> next_index{0};
    std::atomic<bool> failed{false};
    std::string fail_msg;
    std::atomic<std::size_t> fail_idx{0};

    auto worker = [&]() {
        while (!failed.load(std::memory_order_relaxed)) {
            std::size_t idx = next_index.fetch_add(1, std::memory_order_relaxed);
            if (idx >= tasks.size()) {
                break;
            }
            std::uint64_t size = 0;
            auto digest = sha256_file(tasks[idx].abs_path, size);
            if (!digest.has_value()) {
                bool expected = false;
                if (failed.compare_exchange_strong(expected, true)) {
                    fail_idx.store(idx, std::memory_order_relaxed);
                }
                return;
            }
            leaves[idx] = LeafEntry{
                tasks[idx].posix_rel,
                size,
                *digest,
                hash_leaf(tasks[idx].posix_rel, *digest)
            };
        }
    };

    if (worker_count == 1) {
        worker();
    } else {
        std::vector<std::thread> pool;
        pool.reserve(worker_count);
        for (std::size_t i = 0; i < worker_count; ++i) {
            pool.emplace_back(worker);
        }
        for (auto& t : pool) {
            t.join();
        }
    }

    if (failed.load()) {
        error = "Failed to read file: " + tasks[fail_idx.load()].abs_path.string();
        return std::nullopt;
    }

    MerkleTree tree;
    tree.leaves_ = std::move(leaves);
    tree.compute_levels();
    return tree;
}

std::optional<InclusionProof> MerkleTree::prove(std::string_view posix_path) const {
    auto it = std::lower_bound(
        leaves_.begin(),
        leaves_.end(),
        posix_path,
        [](const LeafEntry& entry, std::string_view target) {
            return entry.path < target;
        });
    if (it == leaves_.end() || it->path != posix_path) {
        return std::nullopt;
    }

    std::size_t idx = static_cast<std::size_t>(it - leaves_.begin());
    InclusionProof proof;
    proof.path = it->path;
    proof.size = it->size;
    proof.content_hash = it->content_hash;
    proof.leaf_hash = it->leaf_hash;
    proof.root = root_;

    for (std::size_t lvl = 0; lvl + 1 < levels_.size(); ++lvl) {
        const std::vector<Digest>& nodes = levels_[lvl];
        if ((idx & 1u) == 0) {
            if (idx + 1 < nodes.size()) {
                proof.steps.push_back(ProofStep{nodes[idx + 1], false});
            }
        } else {
            proof.steps.push_back(ProofStep{nodes[idx - 1], true});
        }
        idx /= 2;
    }
    return proof;
}

bool MerkleTree::verify_proof(const InclusionProof& proof, const Digest& expected_root) {
    Digest computed_leaf = hash_leaf(proof.path, proof.content_hash);
    if (!constant_time_equal(computed_leaf, proof.leaf_hash)) {
        return false;
    }
    Digest cur = computed_leaf;
    for (const ProofStep& step : proof.steps) {
        if (step.is_left) {
            cur = hash_node(step.sibling, cur);
        } else {
            cur = hash_node(cur, step.sibling);
        }
    }
    return constant_time_equal(cur, expected_root);
}

TreeDiff MerkleTree::diff(const MerkleTree& base, const MerkleTree& target) {
    TreeDiff result;
    std::size_t i = 0;
    std::size_t j = 0;
    const auto& a = base.leaves_;
    const auto& b = target.leaves_;

    while (i < a.size() && j < b.size()) {
        if (a[i].path < b[j].path) {
            result.removed.push_back(a[i].path);
            ++i;
        } else if (a[i].path > b[j].path) {
            result.added.push_back(b[j].path);
            ++j;
        } else {
            if (a[i].size != b[j].size || !constant_time_equal(a[i].content_hash, b[j].content_hash)) {
                result.modified.push_back(a[i].path);
            }
            ++i;
            ++j;
        }
    }
    while (i < a.size()) {
        result.removed.push_back(a[i].path);
        ++i;
    }
    while (j < b.size()) {
        result.added.push_back(b[j].path);
        ++j;
    }
    return result;
}

} // namespace merkle
