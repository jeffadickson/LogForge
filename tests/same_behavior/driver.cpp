// Runs a script of tests/same_behavior/run.py with the C++ version. The format is described there.
#include "logforge.hpp"

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <thread>

using namespace logforge;

static std::vector<std::string> split(const std::string& text, char separator) {
    std::vector<std::string> parts(1);
    for (char c : text) {
        if (c == separator) parts.emplace_back();
        else parts.back() += c;
    }
    return parts;
}

static LogLevel level_of(const std::string& name) {
    for (int i = 0; i <= 5; ++i) {
        if (name == to_string(static_cast<LogLevel>(i))) return static_cast<LogLevel>(i);
    }
    throw std::runtime_error("unknown level " + name);
}

static Value value_of(const std::string& type, const std::string& text) {
    if (type == "text") return text;
    if (type == "int") return static_cast<int64_t>(std::stoll(text));
    if (type == "number") return std::strtod(text.c_str(), nullptr);
    if (type == "bool") return text == "true";
    if (type == "null") return std::monostate{};
    if (type == "quantity") {
        const auto parts = split(text, '|');
        QuantityValue quantity;
        quantity.kind = parts[0];
        quantity.si_value = std::strtod(parts[1].c_str(), nullptr);
        quantity.display_unit = parts[2];
        return quantity;
    }
    if (type == "nested") {
        return MapValue{{{"user", std::string("ann")},
                         {"password", std::string("hunter2")},
                         {"list", ListValue{{int64_t{1}, MapValue{{{"Token", std::string("abc")}}}}}}}};
    }
    throw std::runtime_error("unknown type " + type);
}

static std::vector<Field> fields_of(const std::vector<std::string>& words, size_t from) {
    std::vector<Field> fields;
    for (size_t i = from; i + 2 < words.size(); i += 3) fields.emplace_back(words[i], value_of(words[i + 1], words[i + 2]));
    return fields;
}

static void set(LogConfig& config, const std::string& key, const std::string& value) {
    if (key == "file_path") config.file_path = value;
    else if (key == "http_endpoint") config.http_endpoint = value;
    else if (key == "tcp_endpoint") config.tcp_endpoint = value;
    else if (key == "spool_dir") config.spool_dir = value;
    else if (key == "run_id") config.run_id = value;
    else if (key == "filter") config.filter_spec = value;
    else if (key == "minimum_level") config.minimum_level = level_of(value);
    else if (key == "queue_capacity") config.queue_capacity = std::stoull(value);
    else if (key == "queue_max_bytes") config.queue_max_bytes = std::stoull(value);
    else if (key == "when_full") config.when_full = value == "wait" ? WhenFull::Wait : WhenFull::DropOldest;
    else if (key == "redact_mode") config.redact_mode = value == "mask" ? RedactionMode::Mask : RedactionMode::HmacHash;
    else if (key == "sampling_initial") config.sampling_initial = std::stoull(value);
    else if (key == "sampling_thereafter") config.sampling_thereafter = std::stoull(value);
    else if (key == "max_file_bytes") config.max_file_bytes = std::stoull(value);
    else if (key == "file_retention") config.file_retention = std::stoull(value);
    else if (key == "compress") { config.compress_rotated_files = true; config.file_compression = value; }
    else throw std::runtime_error("unknown setting " + key);
}

int main(int, char** argv) {
    std::ifstream script(argv[1], std::ios::binary);
    LogConfig config;
    config.application = "app";
    config.machine = "machine";
    std::vector<ScopeGuard> scopes;
    for (std::string line; std::getline(script, line);) {
        const auto words = split(line, '\t');
        const auto& command = words[0];
        if (command == "config") set(config, words[1], words[2]);
        else if (command == "configure") Log::configure(config);
        else if (command == "log") {
            for (int n = std::stoi(words[1]); n > 0; --n) {
                Log::emit(level_of(words[2]), words[4], std::nullopt, words[3].empty() ? std::nullopt : std::optional(words[3]),
                          std::nullopt, std::nullopt, {}, fields_of(words, 5));
            }
        } else if (command == "count") {
            for (int64_t i = 0; i < std::stoi(words[1]); ++i) Log::info(words[2], {{"I", i}});
        } else if (command == "global") Log::set_global_property(words[1], value_of(words[2], words[3]));
        else if (command == "scope") scopes.push_back(Log::scope(fields_of(words, 1)));
        else if (command == "end_scope") scopes.pop_back();
        else if (command == "sink") Log::add_sink([](const LogRecord&) {});
        else if (command == "slow_sink") Log::add_sink([](const LogRecord&) { std::this_thread::sleep_for(std::chrono::milliseconds(300)); });
        else if (command == "template") Log::log_template(LogLevel::Info, words[1], fields_of(words, 2));
        else if (command == "set_enabled") Log::set_enabled(words[1] == "true");
        else if (command == "disable") Log::disable(words[1]);
        else if (command == "enable") Log::enable(words[1]);
        else if (command == "flush") Log::flush(std::chrono::seconds(20));
        else if (command == "sleep") std::this_thread::sleep_for(std::chrono::seconds(1));
        else if (command == "print_dropped") std::cout << "dropped " << Log::dropped_count() << std::endl;
        else if (command == "wait") {
            std::string answer;
            std::cout << "waiting" << std::endl;
            std::getline(std::cin, answer);
        } else throw std::runtime_error("unknown command " + command);
    }
}
