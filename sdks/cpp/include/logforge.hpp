#pragma once

// Zero-dependency single-header C++20 static-only structured logger SDK for LogForge.
// Emits canonical NDJSON over Console, rotating File, TCP, or UDP.

#ifndef _WIN32
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>
#else
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#endif

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <utility>
#include <variant>
#include <vector>

#ifdef _WIN32
#include <process.h>
#endif

namespace logforge {

enum class LogLevel {
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
    Fatal = 5,
    Off = 99
};

inline const char* to_string(LogLevel lvl) noexcept {
    switch (lvl) {
        case LogLevel::Trace: return "Trace";
        case LogLevel::Debug: return "Debug";
        case LogLevel::Info: return "Info";
        case LogLevel::Warn: return "Warn";
        case LogLevel::Error: return "Error";
        case LogLevel::Fatal: return "Fatal";
        case LogLevel::Off: return "Off";
    }
    return "Info";
}

struct QuantityValue {
    std::string kind;
    double si_value = 0.0;
    std::optional<std::string> display_unit;
    std::optional<double> standard_uncertainty;
};

using Value = std::variant<std::monostate, bool, int64_t, double, std::string, QuantityValue>;
using Field = std::pair<std::string, Value>;

struct Artifact {
    std::string kind;
    std::string path;
    std::optional<std::string> label;
    std::optional<std::string> mime_type;
};

struct LogRecord {
    std::string timestamp_utc;
    LogLevel level = LogLevel::Info;
    std::string logger;
    std::string message;
    std::optional<std::string> exception;
    std::optional<std::string> run_id;
    std::string machine;
    std::string application;
    int process_id = 0;
    std::optional<std::string> stage;
    std::optional<double> elapsed_ms;
    std::map<std::string, Value> properties;
    std::vector<Artifact> artifacts;
};

struct LogConfig {
    bool enabled = true;
    std::string application = "cpp-app";
    std::string machine;
    std::optional<std::string> run_id;
    LogLevel minimum_level = LogLevel::Trace;
    bool console_enabled = false;
    std::optional<std::string> file_path;
    uint64_t max_file_bytes = 10ULL * 1024ULL * 1024ULL;
    std::optional<std::string> tcp_endpoint;
    std::optional<std::string> udp_endpoint;
    size_t queue_capacity = 16384;
};

namespace detail {

#ifdef _WIN32
struct WsaInit {
    WsaInit() {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
    }
    ~WsaInit() { WSACleanup(); }
};
inline void ensure_wsa() {
    static WsaInit init;
    (void)init;
}
using SocketHandle = SOCKET;
constexpr SocketHandle kInvalidSocket = INVALID_SOCKET;
inline void close_socket(SocketHandle s) {
    if (s != kInvalidSocket) closesocket(s);
}
#else
inline void ensure_wsa() {}
using SocketHandle = int;
constexpr SocketHandle kInvalidSocket = -1;
inline void close_socket(SocketHandle s) {
    if (s >= 0) ::close(s);
}
#endif

inline std::string default_hostname() {
#ifdef _WIN32
    char buf[256]{};
    DWORD sz = sizeof(buf);
    if (GetComputerNameA(buf, &sz)) return std::string(buf);
    return "win-cpp";
#else
    char buf[256]{};
    if (gethostname(buf, sizeof(buf)) == 0) return std::string(buf);
    return "cpp-host";
#endif
}

inline int current_pid() {
#ifdef _WIN32
    return _getpid();
#else
    return static_cast<int>(getpid());
#endif
}

inline std::string iso_utc_now() {
    using namespace std::chrono;
    auto now = system_clock::now();
    auto ms = duration_cast<milliseconds>(now.time_since_epoch()) % 1000;
    std::time_t tt = system_clock::to_time_t(now);
    std::tm tm_utc{};
#ifdef _WIN32
    gmtime_s(&tm_utc, &tt);
#else
    gmtime_r(&tt, &tm_utc);
#endif
    std::ostringstream oss;
    oss << std::put_time(&tm_utc, "%Y-%m-%dT%H:%M:%S")
        << '.' << std::setw(3) << std::setfill('0') << ms.count() << 'Z';
    return oss.str();
}

inline std::string infer_mime(const std::string& kind, const std::string& path) {
    auto dot = path.find_last_of('.');
    if (dot != std::string::npos) {
        std::string ext = path.substr(dot);
        for (auto& c : ext) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (ext == ".png") return "image/png";
        if (ext == ".jpg" || ext == ".jpeg") return "image/jpeg";
        if (ext == ".zip") return "application/zip";
    }
    if (kind == "screenshot") return "image/png";
    if (kind == "playwright_trace") return "application/zip";
    return "application/octet-stream";
}

inline void append_json_string(std::string& out, const std::string& s) {
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[7];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
}

inline std::string serialize_record(const LogRecord& r) {
    std::string out;
    out.reserve(300);
    out.push_back('{');
    auto add_str = [&](const char* k, const std::string& v, bool comma) {
        if (comma) out.push_back(',');
        append_json_string(out, k);
        out.push_back(':');
        append_json_string(out, v);
    };

    add_str("timestampUtc", r.timestamp_utc, false);
    add_str("level", to_string(r.level), true);
    add_str("logger", r.logger, true);
    add_str("message", r.message, true);
    if (r.run_id) add_str("runId", *r.run_id, true);
    add_str("machine", r.machine, true);
    add_str("application", r.application, true);
    out += ",\"processId\":" + std::to_string(r.process_id);
    if (r.stage) add_str("stage", *r.stage, true);
    if (r.elapsed_ms) {
        std::ostringstream oss;
        oss << std::fixed << std::setprecision(3) << *r.elapsed_ms;
        out += ",\"elapsedMs\":" + oss.str();
    }
    if (r.exception) add_str("exception", *r.exception, true);

    out += ",\"properties\":{";
    bool first = true;
    for (const auto& [k, val] : r.properties) {
        if (!first) out.push_back(',');
        first = false;
        append_json_string(out, k);
        out.push_back(':');
        std::visit([&](const auto& v) {
            using T = std::decay_t<decltype(v)>;
            if constexpr (std::is_same_v<T, std::monostate>) {
                out += "null";
            } else if constexpr (std::is_same_v<T, bool>) {
                out += (v ? "true" : "false");
            } else if constexpr (std::is_same_v<T, int64_t>) {
                out += std::to_string(v);
            } else if constexpr (std::is_same_v<T, double>) {
                std::ostringstream oss;
                oss << v;
                out += oss.str();
            } else if constexpr (std::is_same_v<T, std::string>) {
                append_json_string(out, v);
            } else if constexpr (std::is_same_v<T, QuantityValue>) {
                out += "{\"version\":1,";
                append_json_string(out, "kind");
                out.push_back(':');
                append_json_string(out, v.kind);
                std::ostringstream oss;
                oss << v.si_value;
                out += ",\"siValue\":" + oss.str();
                if (v.display_unit) {
                    out.push_back(',');
                    append_json_string(out, "displayUnit");
                    out.push_back(':');
                    append_json_string(out, *v.display_unit);
                }
                if (v.standard_uncertainty) {
                    std::ostringstream uoss;
                    uoss << *v.standard_uncertainty;
                    out += ",\"standardUncertainty\":" + uoss.str();
                }
                out.push_back('}');
            }
        }, val);
    }
    out.push_back('}');

    out += ",\"artifacts\":[";
    for (size_t i = 0; i < r.artifacts.size(); ++i) {
        if (i > 0) out.push_back(',');
        const auto& a = r.artifacts[i];
        out.push_back('{');
        add_str("kind", a.kind, false);
        add_str("path", a.path, true);
        if (a.label) add_str("label", *a.label, true);
        if (a.mime_type) add_str("mimeType", *a.mime_type, true);
        out.push_back('}');
    }
    out += "]}";
    return out;
}

inline bool parse_host_port(const std::string& ep, std::string& host, std::string& port) {
    auto pos = ep.rfind(':');
    if (pos == std::string::npos || pos == 0 || pos + 1 >= ep.size()) return false;
    host = ep.substr(0, pos);
    port = ep.substr(pos + 1);
    return true;
}

inline SocketHandle connect_tcp(const std::string& ep) {
    ensure_wsa();
    std::string host, port;
    if (!parse_host_port(ep, host, port)) return kInvalidSocket;
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0 || !res) return kInvalidSocket;
    SocketHandle sock = kInvalidSocket;
    for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
        sock = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (sock == kInvalidSocket) continue;
        if (connect(sock, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0) break;
        close_socket(sock);
        sock = kInvalidSocket;
    }
    freeaddrinfo(res);
    return sock;
}

class Dispatcher {
public:
    explicit Dispatcher(LogConfig cfg) : cfg_(std::move(cfg)) {
        worker_ = std::thread([this] { run(); });
    }

    ~Dispatcher() { shutdown(); }

    void enqueue(std::string line) {
        std::lock_guard<std::mutex> lk(mu_);
        if (stopping_) return;
        if (queue_.size() >= cfg_.queue_capacity) {
            queue_.pop_front();
        }
        queue_.push_back(std::move(line));
        cv_.notify_one();
    }

    bool flush(std::chrono::milliseconds timeout) {
        std::unique_lock<std::mutex> lk(mu_);
        uint64_t target = enqueued_seq_ + queue_.size();
        (void)target;
        return cv_flushed_.wait_for(lk, timeout, [&] { return queue_.empty() && !in_flight_; });
    }

    void shutdown() {
        {
            std::lock_guard<std::mutex> lk(mu_);
            if (stopping_) return;
            stopping_ = true;
        }
        cv_.notify_all();
        if (worker_.joinable()) worker_.join();
        close_socket(tcp_sock_);
        tcp_sock_ = kInvalidSocket;
    }

private:
    void run() {
        while (true) {
            std::string line;
            {
                std::unique_lock<std::mutex> lk(mu_);
                cv_.wait(lk, [&] { return stopping_ || !queue_.empty(); });
                if (stopping_ && queue_.empty()) {
                    cv_flushed_.notify_all();
                    break;
                }
                line = std::move(queue_.front());
                queue_.pop_front();
                in_flight_ = true;
            }

            dispatch(line);

            {
                std::lock_guard<std::mutex> lk(mu_);
                in_flight_ = false;
                if (queue_.empty()) cv_flushed_.notify_all();
            }
        }
    }

    void dispatch(const std::string& line) {
        if (cfg_.console_enabled) {
            std::cout << line << '\n';
        }
        if (cfg_.file_path) {
            std::error_code ec;
            auto p = std::filesystem::path(*cfg_.file_path);
            if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path(), ec);
            if (std::filesystem::exists(p, ec) && std::filesystem::file_size(p, ec) >= cfg_.max_file_bytes) {
                std::filesystem::rename(p, *cfg_.file_path + ".bak", ec);
            }
            std::ofstream ofs(*cfg_.file_path, std::ios::app | std::ios::binary);
            if (ofs) {
                ofs.write(line.data(), static_cast<std::streamsize>(line.size()));
                ofs.put('\n');
            }
        }
        if (cfg_.tcp_endpoint) {
            std::string payload = line + "\n";
            for (int attempt = 0; attempt < 2; ++attempt) {
                if (tcp_sock_ == kInvalidSocket) {
                    tcp_sock_ = connect_tcp(*cfg_.tcp_endpoint);
                }
                if (tcp_sock_ != kInvalidSocket) {
                    size_t sent = 0;
                    bool ok = true;
                    while (sent < payload.size()) {
                        int n = send(tcp_sock_, payload.data() + sent, static_cast<int>(payload.size() - sent), 0);
                        if (n <= 0) { ok = false; break; }
                        sent += static_cast<size_t>(n);
                    }
                    if (ok) break;
                    close_socket(tcp_sock_);
                    tcp_sock_ = kInvalidSocket;
                }
            }
        }
        if (cfg_.udp_endpoint) {
            ensure_wsa();
            std::string host, port;
            if (parse_host_port(*cfg_.udp_endpoint, host, port)) {
                addrinfo hints{};
                hints.ai_family = AF_INET;
                hints.ai_socktype = SOCK_DGRAM;
                addrinfo* res = nullptr;
                if (getaddrinfo(host.c_str(), port.c_str(), &hints, &res) == 0 && res) {
                    SocketHandle u = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
                    if (u != kInvalidSocket) {
                        std::string payload = line + "\n";
                        sendto(u, payload.data(), static_cast<int>(payload.size()), 0, res->ai_addr, static_cast<int>(res->ai_addrlen));
                        close_socket(u);
                    }
                    freeaddrinfo(res);
                }
            }
        }
    }

    LogConfig cfg_;
    std::mutex mu_;
    std::condition_variable cv_;
    std::condition_variable cv_flushed_;
    std::deque<std::string> queue_;
    bool stopping_ = false;
    bool in_flight_ = false;
    uint64_t enqueued_seq_ = 0;
    std::thread worker_;
    SocketHandle tcp_sock_ = kInvalidSocket;
};

inline std::vector<std::vector<Field>>& thread_scope_stack() {
    thread_local std::vector<std::vector<Field>> stack;
    return stack;
}

struct GlobalState {
    std::mutex mu;
    LogConfig config;
    std::map<std::string, Value> global_props;
    std::vector<std::function<void(const LogRecord&)>> sinks;
    std::unique_ptr<Dispatcher> dispatcher;

    GlobalState() {
        config.machine = default_hostname();
    }
};

inline GlobalState& global_state() {
    static GlobalState st;
    return st;
}

inline std::atomic<int>& effective_min_level() {
    static std::atomic<int> lvl{static_cast<int>(LogLevel::Off)};
    return lvl;
}

inline void recompute_effective_min_level(const GlobalState& st) noexcept {
    if (!st.config.enabled || (st.sinks.empty() && !st.dispatcher)) {
        effective_min_level().store(static_cast<int>(LogLevel::Off), std::memory_order_relaxed);
    } else {
        effective_min_level().store(static_cast<int>(st.config.minimum_level), std::memory_order_relaxed);
    }
}

} // namespace detail

class ScopeGuard {
public:
    explicit ScopeGuard(std::vector<Field> fields) : active_(true) {
        detail::thread_scope_stack().push_back(std::move(fields));
    }
    ScopeGuard() noexcept : active_(false) {}
    ScopeGuard(const ScopeGuard&) = delete;
    ScopeGuard& operator=(const ScopeGuard&) = delete;
    ScopeGuard(ScopeGuard&& other) noexcept : active_(other.active_) { other.active_ = false; }
    ~ScopeGuard() {
        if (active_ && !detail::thread_scope_stack().empty()) {
            detail::thread_scope_stack().pop_back();
        }
    }
private:
    bool active_ = true;
};

class StageGuard {
public:
    StageGuard(std::string stage_name, std::vector<Field> fields)
        : state_(std::make_unique<State>(std::move(stage_name), std::move(fields))) {}
    StageGuard() noexcept = default;

    StageGuard(const StageGuard&) = delete;
    StageGuard& operator=(const StageGuard&) = delete;
    StageGuard(StageGuard&&) noexcept = default;

    void fail(std::string error) {
        if (state_) state_->failure = std::move(error);
    }

    void attach_artifact(std::string kind, std::string path, std::optional<std::string> label = std::nullopt) {
        if (!state_) return;
        auto mime = detail::infer_mime(kind, path);
        state_->artifacts.push_back(Artifact{std::move(kind), std::move(path), std::move(label), mime});
    }

    ~StageGuard();

private:
    struct State {
        std::string stage_name;
        std::vector<Field> fields;
        std::chrono::steady_clock::time_point start;
        std::optional<std::string> failure;
        std::vector<Artifact> artifacts;
        bool finished = false;

        State(std::string name, std::vector<Field> f)
            : stage_name(std::move(name)), fields(std::move(f)), start(std::chrono::steady_clock::now()) {}
    };
    std::unique_ptr<State> state_;
};

class Log {
public:
    static inline bool is_enabled(LogLevel lvl) noexcept {
#ifdef LOGFORGE_DISABLED
        (void)lvl;
        return false;
#else
        return static_cast<int>(lvl) >= detail::effective_min_level().load(std::memory_order_relaxed);
#endif
    }

    static inline bool is_any_enabled() noexcept {
#ifdef LOGFORGE_DISABLED
        return false;
#else
        return detail::effective_min_level().load(std::memory_order_relaxed) < static_cast<int>(LogLevel::Off);
#endif
    }

    static void configure(LogConfig cfg) {
        if (cfg.machine.empty()) cfg.machine = detail::default_hostname();
        auto& st = detail::global_state();
        std::unique_ptr<detail::Dispatcher> old;
        {
            std::lock_guard<std::mutex> lk(st.mu);
            old = std::move(st.dispatcher);
            st.config = std::move(cfg);
            bool needs_bg = st.config.enabled &&
                            (st.config.console_enabled || st.config.file_path.has_value() ||
                             st.config.tcp_endpoint.has_value() || st.config.udp_endpoint.has_value());
            if (needs_bg) {
                st.dispatcher = std::make_unique<detail::Dispatcher>(st.config);
            }
            detail::recompute_effective_min_level(st);
        }
        old.reset();
    }

    static void set_enabled(bool enabled) {
        auto& st = detail::global_state();
        std::unique_ptr<detail::Dispatcher> old;
        {
            std::lock_guard<std::mutex> lk(st.mu);
            st.config.enabled = enabled;
            if (!enabled) {
                old = std::move(st.dispatcher);
            } else if (!st.dispatcher) {
                bool needs_bg = st.config.console_enabled || st.config.file_path.has_value() ||
                                st.config.tcp_endpoint.has_value() || st.config.udp_endpoint.has_value();
                if (needs_bg) st.dispatcher = std::make_unique<detail::Dispatcher>(st.config);
            }
            detail::recompute_effective_min_level(st);
        }
        old.reset();
    }

    static void set_minimum_level(LogLevel lvl) {
        auto& st = detail::global_state();
        std::lock_guard<std::mutex> lk(st.mu);
        st.config.minimum_level = lvl;
        detail::recompute_effective_min_level(st);
    }

    static void add_sink(std::function<void(const LogRecord&)> sink) {
        auto& st = detail::global_state();
        std::lock_guard<std::mutex> lk(st.mu);
        st.sinks.push_back(std::move(sink));
        detail::recompute_effective_min_level(st);
    }

    static void clear_sinks() {
        auto& st = detail::global_state();
        std::lock_guard<std::mutex> lk(st.mu);
        st.sinks.clear();
        detail::recompute_effective_min_level(st);
    }

    static void set_global_property(const std::string& key, Value val) {
        auto& st = detail::global_state();
        std::lock_guard<std::mutex> lk(st.mu);
        st.global_props[key] = std::move(val);
    }

    static void set_run_id(std::optional<std::string> run_id) {
        auto& st = detail::global_state();
        std::lock_guard<std::mutex> lk(st.mu);
        st.config.run_id = std::move(run_id);
    }

    [[nodiscard]] static ScopeGuard scope(std::vector<Field> fields) {
        if (!is_any_enabled()) return ScopeGuard();
        return ScopeGuard(std::move(fields));
    }

    [[nodiscard]] static StageGuard stage(std::string stage_name, std::vector<Field> fields = {}) {
        if (!is_enabled(LogLevel::Info)) return StageGuard();
        return StageGuard(std::move(stage_name), std::move(fields));
    }

    [[nodiscard]] static ScopeGuard correlation(
        std::optional<std::string> trace_id = std::nullopt,
        std::optional<std::string> span_id = std::nullopt) {
        if (!is_any_enabled()) return ScopeGuard();
        auto gen_hex = []() {
            static std::atomic<uint64_t> seq{1};
            uint64_t n = seq.fetch_add(1, std::memory_order_relaxed);
            uint64_t t = static_cast<uint64_t>(
                std::chrono::steady_clock::now().time_since_epoch().count());
            char buf[32];
            std::snprintf(buf, sizeof(buf), "%08x%08x",
                          static_cast<unsigned>((t ^ 0x9e3779b9ULL) & 0xffffffffULL),
                          static_cast<unsigned>(n & 0xffffffffULL));
            return std::string(buf);
        };
        return scope({
            {"TraceId", Value(trace_id.has_value() ? *trace_id : gen_hex())},
            {"SpanId", Value(span_id.has_value() ? *span_id : gen_hex())}
        });
    }

    static void metric(const std::string& name, double value,
                       std::optional<std::string> unit = std::nullopt,
                       std::vector<Field> fields = {}) {
        if (!is_enabled(LogLevel::Info)) return;
        fields.emplace_back("MetricName", name);
        fields.emplace_back("MetricValue", value);
        std::ostringstream oss;
        oss << "Metric " << name << "=" << value;
        if (unit) {
            oss << ' ' << *unit;
            fields.emplace_back("MetricUnit", *unit);
        }
        emit(LogLevel::Info, oss.str(), std::nullopt, std::nullopt, std::nullopt, std::nullopt, {}, std::move(fields));
    }

    static void quantity(const std::string& name, double si_value, const std::string& kind,
                         std::optional<std::string> display_unit = std::nullopt,
                         std::optional<double> standard_uncertainty = std::nullopt,
                         std::vector<Field> fields = {}) {
        if (!is_enabled(LogLevel::Info)) return;
        fields.emplace_back(name, QuantityValue{kind, si_value, display_unit, standard_uncertainty});
        std::ostringstream oss;
        oss << "Quantity " << name << "=" << si_value << ' ' << display_unit.value_or("SI");
        if (standard_uncertainty) oss << " +/- " << *standard_uncertainty;
        oss << " (" << kind << ')';
        emit(LogLevel::Info, oss.str(), std::nullopt, std::nullopt, std::nullopt, std::nullopt, {}, std::move(fields));
    }

    static void measurement(const std::string& name, double si_value, double standard_uncertainty,
                            const std::string& kind, std::optional<std::string> display_unit = std::nullopt,
                            std::vector<Field> fields = {}) {
        quantity(name, si_value, kind, std::move(display_unit), standard_uncertainty, std::move(fields));
    }

    static void trace(const std::string& msg, std::vector<Field> fields = {}) {
        emit(LogLevel::Trace, msg, std::nullopt, std::nullopt, std::nullopt, std::nullopt, {}, std::move(fields));
    }
    static void debug(const std::string& msg, std::vector<Field> fields = {}) {
        emit(LogLevel::Debug, msg, std::nullopt, std::nullopt, std::nullopt, std::nullopt, {}, std::move(fields));
    }
    static void info(const std::string& msg, std::vector<Field> fields = {}) {
        emit(LogLevel::Info, msg, std::nullopt, std::nullopt, std::nullopt, std::nullopt, {}, std::move(fields));
    }
    static void warn(const std::string& msg, std::vector<Field> fields = {}) {
        emit(LogLevel::Warn, msg, std::nullopt, std::nullopt, std::nullopt, std::nullopt, {}, std::move(fields));
    }
    static void error(const std::string& msg, std::optional<std::string> ex = std::nullopt, std::vector<Field> fields = {}) {
        emit(LogLevel::Error, msg, std::move(ex), std::nullopt, std::nullopt, std::nullopt, {}, std::move(fields));
    }
    static void fatal(const std::string& msg, std::optional<std::string> ex = std::nullopt, std::vector<Field> fields = {}) {
        emit(LogLevel::Fatal, msg, std::move(ex), std::nullopt, std::nullopt, std::nullopt, {}, std::move(fields));
    }

    static void screenshot(const std::string& msg, const std::string& image_path,
                           std::optional<std::string> label = std::nullopt, std::vector<Field> fields = {}) {
        Artifact art{"screenshot", image_path, label.value_or("Screenshot"), detail::infer_mime("screenshot", image_path)};
        emit(LogLevel::Info, msg, std::nullopt, std::nullopt, std::nullopt, std::nullopt, {std::move(art)}, std::move(fields));
    }

    static void playwright_trace(const std::string& msg, const std::string& trace_zip_path,
                                 std::optional<std::string> label = std::nullopt, std::vector<Field> fields = {}) {
        Artifact art{"playwright_trace", trace_zip_path, label.value_or("Playwright Trace"), "application/zip"};
        emit(LogLevel::Info, msg, std::nullopt, std::nullopt, std::nullopt, std::nullopt, {std::move(art)}, std::move(fields));
    }

    static void artifact(const std::string& msg, std::string kind, std::string path,
                         std::optional<std::string> label = std::nullopt, std::vector<Field> fields = {}) {
        auto mime = detail::infer_mime(kind, path);
        Artifact art{std::move(kind), std::move(path), std::move(label), std::move(mime)};
        emit(LogLevel::Info, msg, std::nullopt, std::nullopt, std::nullopt, std::nullopt, {std::move(art)}, std::move(fields));
    }

    static bool flush(std::chrono::milliseconds timeout = std::chrono::milliseconds(5000)) {
        auto& st = detail::global_state();
        std::lock_guard<std::mutex> lk(st.mu);
        if (!st.dispatcher) return true;
        return st.dispatcher->flush(timeout);
    }

    static void shutdown() {
        auto& st = detail::global_state();
        std::unique_ptr<detail::Dispatcher> old;
        {
            std::lock_guard<std::mutex> lk(st.mu);
            old = std::move(st.dispatcher);
            detail::recompute_effective_min_level(st);
        }
        old.reset();
    }

    static void emit(LogLevel level,
                     const std::string& message,
                     std::optional<std::string> exception,
                     std::optional<std::string> logger,
                     std::optional<std::string> stage,
                     std::optional<double> elapsed_ms,
                     std::vector<Artifact> artifacts,
                     std::vector<Field> fields) {
        if (!is_enabled(level)) return;
        auto& st = detail::global_state();
        LogConfig cfg;
        std::map<std::string, Value> props;
        std::vector<std::function<void(const LogRecord&)>> sinks;
        bool has_dispatcher = false;

        {
            std::lock_guard<std::mutex> lk(st.mu);
            if (!st.config.enabled || static_cast<int>(level) < static_cast<int>(st.config.minimum_level)) return;
            if (st.sinks.empty() && !st.dispatcher) return;
            cfg = st.config;
            props = st.global_props;
            sinks = st.sinks;
            has_dispatcher = (st.dispatcher != nullptr);
        }

        for (const auto& frame : detail::thread_scope_stack()) {
            for (const auto& [k, v] : frame) {
                props[k] = v;
            }
        }
        for (auto& [k, v] : fields) {
            props[k] = std::move(v);
        }

        std::optional<std::string> run_id = cfg.run_id;
        if (auto it = props.find("RunId"); it != props.end() && std::holds_alternative<std::string>(it->second)) {
            run_id = std::get<std::string>(it->second);
        }

        LogRecord rec{
            detail::iso_utc_now(),
            level,
            logger.value_or(cfg.application),
            message,
            std::move(exception),
            std::move(run_id),
            cfg.machine,
            cfg.application,
            detail::current_pid(),
            std::move(stage),
            elapsed_ms,
            std::move(props),
            std::move(artifacts)
        };

        for (const auto& sink : sinks) {
            sink(rec);
        }

        if (has_dispatcher) {
            auto json = detail::serialize_record(rec);
            std::lock_guard<std::mutex> lk(st.mu);
            if (st.dispatcher) st.dispatcher->enqueue(std::move(json));
        }
    }
};

inline StageGuard::~StageGuard() {
    if (!state_ || state_->finished) return;
    state_->finished = true;
    auto end = std::chrono::steady_clock::now();
    double elapsed = std::chrono::duration<double, std::milli>(end - state_->start).count();
    std::ostringstream oss;
    if (state_->failure) {
        oss << "Stage '" << state_->stage_name << "' failed after " << std::fixed << std::setprecision(1) << elapsed << "ms: " << *state_->failure;
        Log::emit(LogLevel::Error, oss.str(), state_->failure, std::nullopt, state_->stage_name, elapsed, std::move(state_->artifacts), std::move(state_->fields));
    } else {
        oss << "Stage '" << state_->stage_name << "' completed in " << std::fixed << std::setprecision(1) << elapsed << "ms";
        Log::emit(LogLevel::Info, oss.str(), std::nullopt, std::nullopt, state_->stage_name, elapsed, std::move(state_->artifacts), std::move(state_->fields));
    }
}

} // namespace logforge

#ifdef LOGFORGE_DISABLED
#define LOGFORGE_TRACE(msg, ...) ((void)0)
#define LOGFORGE_DEBUG(msg, ...) ((void)0)
#define LOGFORGE_INFO(msg, ...)  ((void)0)
#define LOGFORGE_WARN(msg, ...)  ((void)0)
#define LOGFORGE_ERROR(msg, ex, ...) ((void)0)
#else
#define LOGFORGE_TRACE(msg, ...) \
    do { if (::logforge::Log::is_enabled(::logforge::LogLevel::Trace)) [[unlikely]] { \
        ::logforge::Log::trace((msg), {{"SourceFile", std::string(__FILE__)}, {"SourceLine", int64_t(__LINE__)}, ##__VA_ARGS__}); \
    } } while (0)
#define LOGFORGE_DEBUG(msg, ...) \
    do { if (::logforge::Log::is_enabled(::logforge::LogLevel::Debug)) [[unlikely]] { \
        ::logforge::Log::debug((msg), {{"SourceFile", std::string(__FILE__)}, {"SourceLine", int64_t(__LINE__)}, ##__VA_ARGS__}); \
    } } while (0)
#define LOGFORGE_INFO(msg, ...) \
    do { if (::logforge::Log::is_enabled(::logforge::LogLevel::Info)) [[unlikely]] { \
        ::logforge::Log::info((msg), {{"SourceFile", std::string(__FILE__)}, {"SourceLine", int64_t(__LINE__)}, ##__VA_ARGS__}); \
    } } while (0)
#define LOGFORGE_WARN(msg, ...) \
    do { if (::logforge::Log::is_enabled(::logforge::LogLevel::Warn)) [[unlikely]] { \
        ::logforge::Log::warn((msg), {{"SourceFile", std::string(__FILE__)}, {"SourceLine", int64_t(__LINE__)}, ##__VA_ARGS__}); \
    } } while (0)
#define LOGFORGE_ERROR(msg, ex, ...) \
    do { if (::logforge::Log::is_enabled(::logforge::LogLevel::Error)) [[unlikely]] { \
        ::logforge::Log::error((msg), (ex), {{"SourceFile", std::string(__FILE__)}, {"SourceLine", int64_t(__LINE__)}, ##__VA_ARGS__}); \
    } } while (0)
#endif
