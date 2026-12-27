#include "merkle/manifest.hpp"

#include <cctype>
#include <fstream>
#include <iomanip>
#include <map>
#include <sstream>
#include <variant>
#include <vector>

namespace merkle {

namespace {

constexpr int kFormatVersion = 1;
constexpr std::string_view kAlgorithmName = "sha256-domain-sep";

std::string json_escape(std::string_view sv) {
    std::ostringstream oss;
    for (unsigned char c : sv) {
        switch (c) {
            case '"': oss << "\\\""; break;
            case '\\': oss << "\\\\"; break;
            case '\b': oss << "\\b"; break;
            case '\f': oss << "\\f"; break;
            case '\n': oss << "\\n"; break;
            case '\r': oss << "\\r"; break;
            case '\t': oss << "\\t"; break;
            default:
                if (c < 0x20) {
                    oss << "\\u" << std::hex << std::setw(4) << std::setfill('0')
                        << static_cast<unsigned int>(c) << std::dec;
                } else {
                    oss << static_cast<char>(c);
                }
                break;
        }
    }
    return oss.str();
}

struct JsonValue;
using JsonObject = std::map<std::string, JsonValue>;
using JsonArray = std::vector<JsonValue>;

struct JsonValue {
    using Storage = std::variant<std::nullptr_t, bool, std::uint64_t, std::string, JsonArray, JsonObject>;
    Storage value = nullptr;

    bool is_object() const { return std::holds_alternative<JsonObject>(value); }
    bool is_array() const { return std::holds_alternative<JsonArray>(value); }
    bool is_string() const { return std::holds_alternative<std::string>(value); }
    bool is_uint() const { return std::holds_alternative<std::uint64_t>(value); }

    const JsonObject& as_object() const { return std::get<JsonObject>(value); }
    const JsonArray& as_array() const { return std::get<JsonArray>(value); }
    const std::string& as_string() const { return std::get<std::string>(value); }
    std::uint64_t as_uint() const { return std::get<std::uint64_t>(value); }
};

class JsonParser {
public:
    explicit JsonParser(std::string_view input) : input_(input) {}

    std::optional<JsonValue> parse(std::string& error) {
        skip_ws();
        auto val = parse_value(error);
        if (!val.has_value()) {
            return std::nullopt;
        }
        skip_ws();
        if (pos_ != input_.size()) {
            error = "Unexpected trailing characters in JSON";
            return std::nullopt;
        }
        return val;
    }

private:
    void skip_ws() {
        while (pos_ < input_.size() && std::isspace(static_cast<unsigned char>(input_[pos_]))) {
            ++pos_;
        }
    }

    static void append_utf8(std::string& out, std::uint32_t cp) {
        if (cp <= 0x7Fu) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FFu) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp <= 0xFFFFu) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }

    bool parse_hex4(std::uint32_t& out) {
        if (pos_ + 4 > input_.size()) {
            return false;
        }
        std::uint32_t val = 0;
        for (int i = 0; i < 4; ++i) {
            char c = input_[pos_++];
            val <<= 4;
            if (c >= '0' && c <= '9') val |= static_cast<std::uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') val |= static_cast<std::uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') val |= static_cast<std::uint32_t>(c - 'A' + 10);
            else return false;
        }
        out = val;
        return true;
    }

    std::optional<std::string> parse_string(std::string& error) {
        if (pos_ >= input_.size() || input_[pos_] != '"') {
            error = "Expected string";
            return std::nullopt;
        }
        ++pos_;
        std::string out;
        while (pos_ < input_.size()) {
            char c = input_[pos_++];
            if (c == '"') {
                return out;
            }
            if (c == '\\') {
                if (pos_ >= input_.size()) {
                    error = "Unterminated escape sequence";
                    return std::nullopt;
                }
                char esc = input_[pos_++];
                switch (esc) {
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    case '/': out.push_back('/'); break;
                    case 'b': out.push_back('\b'); break;
                    case 'f': out.push_back('\f'); break;
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case 'u': {
                        std::uint32_t cp = 0;
                        if (!parse_hex4(cp)) {
                            error = "Invalid unicode escape";
                            return std::nullopt;
                        }
                        if (cp >= 0xD800u && cp <= 0xDBFFu &&
                            pos_ + 2 <= input_.size() && input_[pos_] == '\\' && input_[pos_ + 1] == 'u') {
                            pos_ += 2;
                            std::uint32_t low = 0;
                            if (!parse_hex4(low) || low < 0xDC00u || low > 0xDFFFu) {
                                error = "Invalid surrogate pair";
                                return std::nullopt;
                            }
                            cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
                        }
                        append_utf8(out, cp);
                        break;
                    }
                    default:
                        error = "Invalid escape character";
                        return std::nullopt;
                }
            } else if (static_cast<unsigned char>(c) < 0x20) {
                error = "Unescaped control character in string";
                return std::nullopt;
            } else {
                out.push_back(c);
            }
        }
        error = "Unterminated string";
        return std::nullopt;
    }

    std::optional<std::uint64_t> parse_uint(std::string& error) {
        if (pos_ >= input_.size() || !std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
            error = "Expected unsigned integer";
            return std::nullopt;
        }
        std::uint64_t value = 0;
        while (pos_ < input_.size() && std::isdigit(static_cast<unsigned char>(input_[pos_]))) {
            std::uint64_t digit = static_cast<std::uint64_t>(input_[pos_++] - '0');
            if (value > (UINT64_MAX - digit) / 10) {
                error = "Integer overflow in JSON";
                return std::nullopt;
            }
            value = value * 10 + digit;
        }
        return value;
    }

    std::optional<JsonValue> parse_array(std::string& error) {
        ++pos_;
        JsonArray arr;
        skip_ws();
        if (pos_ < input_.size() && input_[pos_] == ']') {
            ++pos_;
            return JsonValue{std::move(arr)};
        }
        while (true) {
            skip_ws();
            auto elem = parse_value(error);
            if (!elem.has_value()) {
                return std::nullopt;
            }
            arr.push_back(std::move(*elem));
            skip_ws();
            if (pos_ >= input_.size()) {
                error = "Unterminated array";
                return std::nullopt;
            }
            if (input_[pos_] == ']') {
                ++pos_;
                return JsonValue{std::move(arr)};
            }
            if (input_[pos_] != ',') {
                error = "Expected ',' or ']' in array";
                return std::nullopt;
            }
            ++pos_;
        }
    }

    std::optional<JsonValue> parse_object(std::string& error) {
        ++pos_;
        JsonObject obj;
        skip_ws();
        if (pos_ < input_.size() && input_[pos_] == '}') {
            ++pos_;
            return JsonValue{std::move(obj)};
        }
        while (true) {
            skip_ws();
            auto key = parse_string(error);
            if (!key.has_value()) {
                return std::nullopt;
            }
            skip_ws();
            if (pos_ >= input_.size() || input_[pos_] != ':') {
                error = "Expected ':' after object key";
                return std::nullopt;
            }
            ++pos_;
            skip_ws();
            auto val = parse_value(error);
            if (!val.has_value()) {
                return std::nullopt;
            }
            obj[*key] = std::move(*val);
            skip_ws();
            if (pos_ >= input_.size()) {
                error = "Unterminated object";
                return std::nullopt;
            }
            if (input_[pos_] == '}') {
                ++pos_;
                return JsonValue{std::move(obj)};
            }
            if (input_[pos_] != ',') {
                error = "Expected ',' or '}' in object";
                return std::nullopt;
            }
            ++pos_;
        }
    }

    std::optional<JsonValue> parse_value(std::string& error) {
        if (pos_ >= input_.size()) {
            error = "Unexpected end of JSON";
            return std::nullopt;
        }
        char c = input_[pos_];
        if (c == '{') return parse_object(error);
        if (c == '[') return parse_array(error);
        if (c == '"') {
            auto s = parse_string(error);
            if (!s.has_value()) return std::nullopt;
            return JsonValue{std::move(*s)};
        }
        if (std::isdigit(static_cast<unsigned char>(c))) {
            auto u = parse_uint(error);
            if (!u.has_value()) return std::nullopt;
            return JsonValue{*u};
        }
        if (input_.substr(pos_, 4) == "true") {
            pos_ += 4;
            return JsonValue{true};
        }
        if (input_.substr(pos_, 5) == "false") {
            pos_ += 5;
            return JsonValue{false};
        }
        if (input_.substr(pos_, 4) == "null") {
            pos_ += 4;
            return JsonValue{nullptr};
        }
        error = "Invalid JSON token";
        return std::nullopt;
    }

    std::string_view input_;
    std::size_t pos_ = 0;
};

const JsonValue* find_field(const JsonObject& obj, const std::string& key) {
    auto it = obj.find(key);
    return (it == obj.end()) ? nullptr : &it->second;
}

std::optional<std::string> get_string(const JsonObject& obj, const std::string& key) {
    const JsonValue* v = find_field(obj, key);
    if (!v || !v->is_string()) return std::nullopt;
    return v->as_string();
}

std::optional<std::uint64_t> get_uint(const JsonObject& obj, const std::string& key) {
    const JsonValue* v = find_field(obj, key);
    if (!v || !v->is_uint()) return std::nullopt;
    return v->as_uint();
}

std::optional<Digest> get_digest(const JsonObject& obj, const std::string& key) {
    auto s = get_string(obj, key);
    if (!s.has_value()) return std::nullopt;
    return from_hex(*s);
}

std::optional<std::string> read_entire_file(const std::filesystem::path& path, std::string& error) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        error = "Cannot open file: " + path.string();
        return std::nullopt;
    }
    std::ostringstream oss;
    oss << in.rdbuf();
    return oss.str();
}

bool write_entire_file(const std::filesystem::path& path, std::string_view data, std::string& error) {
    std::ofstream out(path, std::ios::binary);
    if (!out) {
        error = "Cannot write file: " + path.string();
        return false;
    }
    out.write(data.data(), static_cast<std::streamsize>(data.size()));
    if (!out) {
        error = "Write failed: " + path.string();
        return false;
    }
    return true;
}

} // namespace

std::string serialize_manifest(const MerkleTree& tree) {
    std::ostringstream oss;
    oss << "{\n"
        << "  \"version\": " << kFormatVersion << ",\n"
        << "  \"algorithm\": \"" << kAlgorithmName << "\",\n"
        << "  \"root\": \"" << to_hex(tree.root()) << "\",\n"
        << "  \"file_count\": " << tree.file_count() << ",\n"
        << "  \"files\": [";
    const auto& leaves = tree.leaves();
    if (!leaves.empty()) {
        oss << "\n";
    }
    for (std::size_t i = 0; i < leaves.size(); ++i) {
        const LeafEntry& leaf = leaves[i];
        oss << "    {\n"
            << "      \"path\": \"" << json_escape(leaf.path) << "\",\n"
            << "      \"size\": " << leaf.size << ",\n"
            << "      \"content_hash\": \"" << to_hex(leaf.content_hash) << "\",\n"
            << "      \"leaf_hash\": \"" << to_hex(leaf.leaf_hash) << "\"\n"
            << "    }" << (i + 1 < leaves.size() ? "," : "") << "\n";
    }
    if (!leaves.empty()) {
        oss << "  ";
    }
    oss << "]\n}\n";
    return oss.str();
}

std::optional<MerkleTree> parse_manifest(std::string_view json, std::string& error) {
    JsonParser parser(json);
    auto root_val = parser.parse(error);
    if (!root_val.has_value() || !root_val->is_object()) {
        if (error.empty()) error = "Manifest root must be a JSON object";
        return std::nullopt;
    }
    const JsonObject& obj = root_val->as_object();

    auto version = get_uint(obj, "version");
    auto algorithm = get_string(obj, "algorithm");
    auto expected_root = get_digest(obj, "root");
    auto file_count = get_uint(obj, "file_count");
    const JsonValue* files_val = find_field(obj, "files");

    if (!version || *version != kFormatVersion) {
        error = "Unsupported manifest version";
        return std::nullopt;
    }
    if (!algorithm || *algorithm != kAlgorithmName) {
        error = "Unsupported manifest algorithm";
        return std::nullopt;
    }
    if (!expected_root) {
        error = "Missing or invalid manifest root hash";
        return std::nullopt;
    }
    if (!files_val || !files_val->is_array()) {
        error = "Missing or invalid files array";
        return std::nullopt;
    }

    const JsonArray& files = files_val->as_array();
    if (file_count && *file_count != files.size()) {
        error = "Manifest file_count mismatch";
        return std::nullopt;
    }

    std::vector<LeafEntry> leaves;
    leaves.reserve(files.size());
    for (const JsonValue& item : files) {
        if (!item.is_object()) {
            error = "Manifest entry must be an object";
            return std::nullopt;
        }
        const JsonObject& entry_obj = item.as_object();
        auto path = get_string(entry_obj, "path");
        auto size = get_uint(entry_obj, "size");
        auto content_hash = get_digest(entry_obj, "content_hash");
        auto leaf_hash = get_digest(entry_obj, "leaf_hash");
        if (!path || !size || !content_hash || !leaf_hash) {
            error = "Invalid manifest file entry";
            return std::nullopt;
        }
        Digest expected_leaf = hash_leaf(*path, *content_hash);
        if (!constant_time_equal(expected_leaf, *leaf_hash)) {
            error = "Manifest leaf hash mismatch for: " + *path;
            return std::nullopt;
        }
        leaves.push_back(LeafEntry{*path, *size, *content_hash, *leaf_hash});
    }

    MerkleTree tree = MerkleTree::build_from_leaves(std::move(leaves));
    if (!constant_time_equal(tree.root(), *expected_root)) {
        error = "Manifest root hash mismatch";
        return std::nullopt;
    }
    return tree;
}

bool write_manifest(const std::filesystem::path& path, const MerkleTree& tree, std::string& error) {
    return write_entire_file(path, serialize_manifest(tree), error);
}

std::optional<MerkleTree> read_manifest(const std::filesystem::path& path, std::string& error) {
    auto content = read_entire_file(path, error);
    if (!content.has_value()) {
        return std::nullopt;
    }
    return parse_manifest(*content, error);
}

std::string serialize_proof(const InclusionProof& proof) {
    std::ostringstream oss;
    oss << "{\n"
        << "  \"version\": " << kFormatVersion << ",\n"
        << "  \"algorithm\": \"" << kAlgorithmName << "\",\n"
        << "  \"root\": \"" << to_hex(proof.root) << "\",\n"
        << "  \"path\": \"" << json_escape(proof.path) << "\",\n"
        << "  \"size\": " << proof.size << ",\n"
        << "  \"content_hash\": \"" << to_hex(proof.content_hash) << "\",\n"
        << "  \"leaf_hash\": \"" << to_hex(proof.leaf_hash) << "\",\n"
        << "  \"steps\": [";
    if (!proof.steps.empty()) {
        oss << "\n";
    }
    for (std::size_t i = 0; i < proof.steps.size(); ++i) {
        const ProofStep& step = proof.steps[i];
        oss << "    {\n"
            << "      \"position\": \"" << (step.is_left ? "left" : "right") << "\",\n"
            << "      \"hash\": \"" << to_hex(step.sibling) << "\"\n"
            << "    }" << (i + 1 < proof.steps.size() ? "," : "") << "\n";
    }
    if (!proof.steps.empty()) {
        oss << "  ";
    }
    oss << "]\n}\n";
    return oss.str();
}

std::optional<InclusionProof> parse_proof(std::string_view json, std::string& error) {
    JsonParser parser(json);
    auto root_val = parser.parse(error);
    if (!root_val.has_value() || !root_val->is_object()) {
        if (error.empty()) error = "Proof root must be a JSON object";
        return std::nullopt;
    }
    const JsonObject& obj = root_val->as_object();

    auto version = get_uint(obj, "version");
    auto algorithm = get_string(obj, "algorithm");
    auto root = get_digest(obj, "root");
    auto path = get_string(obj, "path");
    auto size = get_uint(obj, "size");
    auto content_hash = get_digest(obj, "content_hash");
    auto leaf_hash = get_digest(obj, "leaf_hash");
    const JsonValue* steps_val = find_field(obj, "steps");

    if (!version || *version != kFormatVersion) {
        error = "Unsupported proof version";
        return std::nullopt;
    }
    if (!algorithm || *algorithm != kAlgorithmName) {
        error = "Unsupported proof algorithm";
        return std::nullopt;
    }
    if (!root || !path || !size || !content_hash || !leaf_hash || !steps_val || !steps_val->is_array()) {
        error = "Missing or invalid proof fields";
        return std::nullopt;
    }

    InclusionProof proof;
    proof.path = *path;
    proof.size = *size;
    proof.content_hash = *content_hash;
    proof.leaf_hash = *leaf_hash;
    proof.root = *root;

    for (const JsonValue& s : steps_val->as_array()) {
        if (!s.is_object()) {
            error = "Proof step must be an object";
            return std::nullopt;
        }
        const JsonObject& so = s.as_object();
        auto position = get_string(so, "position");
        auto hash = get_digest(so, "hash");
        if (!position || !hash || (*position != "left" && *position != "right")) {
            error = "Invalid proof step";
            return std::nullopt;
        }
        proof.steps.push_back(ProofStep{*hash, *position == "left"});
    }
    return proof;
}

bool write_proof(const std::filesystem::path& path, const InclusionProof& proof, std::string& error) {
    return write_entire_file(path, serialize_proof(proof), error);
}

std::optional<InclusionProof> read_proof(const std::filesystem::path& path, std::string& error) {
    auto content = read_entire_file(path, error);
    if (!content.has_value()) {
        return std::nullopt;
    }
    return parse_proof(*content, error);
}

std::string serialize_diff_json(const TreeDiff& diff) {
    auto write_list = [](std::ostringstream& oss, const std::vector<std::string>& items) {
        oss << "[";
        for (std::size_t i = 0; i < items.size(); ++i) {
            if (i > 0) oss << ", ";
            oss << "\"" << json_escape(items[i]) << "\"";
        }
        oss << "]";
    };
    std::ostringstream oss;
    oss << "{\n"
        << "  \"identical\": " << (diff.identical() ? "true" : "false") << ",\n"
        << "  \"added\": ";
    write_list(oss, diff.added);
    oss << ",\n  \"removed\": ";
    write_list(oss, diff.removed);
    oss << ",\n  \"modified\": ";
    write_list(oss, diff.modified);
    oss << "\n}\n";
    return oss.str();
}

} // namespace merkle
