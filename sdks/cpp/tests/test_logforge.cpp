#undef NDEBUG // The checks are asserts, in a Release build too
#include "logforge.hpp"

#include <algorithm>
#include <atomic>
#include <cassert>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <cstdlib>
#include <iostream>
#include <new>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <sys/select.h>
#endif

static void test_nested_values() {
    using namespace logforge;
    std::vector<LogRecord> seen;
    LogConfig config;
    config.redact_mode = RedactionMode::Mask;
    Log::configure(config);
    Log::add_sink([&](const LogRecord& record) { seen.push_back(record); }, LogLevel::Trace, nullptr, SinkThread::Caller);
    const MapValue user{{{"Name", std::string("Ann")}, {"Token", std::string("abc-1234")}, {"None", std::monostate{}}}};
    Log::log_template(LogLevel::Info, "User {User}", {{"User", user}, {"List", ListValue{{int64_t(1), 2.5, user}}}});
    Log::clear_sinks();
    assert(seen.size() == 1 && seen[0].thread_id != 0);
    assert(seen[0].message == "User {\"Name\":\"Ann\",\"Token\":\"abc-1234\",\"None\":null}");
    const auto json = detail::serialize_record(seen[0]);
    assert(json.find("\"List\":[1,2.5,{\"Name\":\"Ann\",\"Token\":\"***1234\",\"None\":null}]") != std::string::npos);
    assert(json.find("\"threadId\":" + std::to_string(seen[0].thread_id)) != std::string::npos);

    // Packed for the queue and back
    const Field all{"All", ListValue{{user, true, int64_t(-1), 0.1, QuantityValue{"Pressure", 5.0, "kPa", 0.5}, std::string(300, 'x')}}};
    detail::Packer counter;
    counter.field(all);
    std::vector<char> bytes(counter.size());
    detail::Packer(bytes.data()).field(all);
    const Field back = detail::Unpacker(bytes.data()).field();
    assert(back.first == "All" && detail::format_value_inline(back.second) == detail::format_value_inline(all.second));
}

static thread_local int allocations = 0;
static std::atomic<int> slabs{0};

// The sanitizers have their own.
#if defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
#define LOGFORGE_TEST_SANITIZED
#endif
#endif
#if !defined(LOGFORGE_TEST_SANITIZED) && !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
#define LOGFORGE_TEST_COUNTS_ALLOCATIONS
void* operator new(size_t size) {
    ++allocations;
    if (size == 64 * 1024) ++slabs;
    if (void* memory = std::malloc(size)) return memory;
    throw std::bad_alloc();
}
void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, size_t) noexcept { std::free(memory); }
#endif

// The queue takes its memory once. While the writer is held up, the times are still those of the calls.
static void test_queue_memory_and_times() {
    using namespace logforge;
    using namespace std::chrono_literals;
    LogConfig config;
    config.minimum_level = LogLevel::Trace;
    Log::configure(config);
    std::atomic<bool> hold{true};
    std::vector<std::string> times;
    std::atomic<size_t> count{0};
    Log::add_sink([&](const LogRecord& record) {
        while (hold) std::this_thread::sleep_for(1ms);
        if (record.level == LogLevel::Warn) times.push_back(record.timestamp_utc);
        ++count;
    });
    const auto burst = [&] {
        hold = true;
        for (int i = 0; i < 5000; ++i) Log::info("short", std::vector<Field>{});
        hold = false;
        const bool written = Log::flush(20s);
        assert(written);
    };
    for (int round = 0; round < 2; ++round) burst();
    const int slabs_before = slabs;
    for (int round = 0; round < 5; ++round) burst();
    hold = true;
    const std::string message = "short";
    const int before = allocations;
    for (int i = 0; i < 100; ++i) Log::info(message);
    const int after = allocations;
#ifdef LOGFORGE_TEST_COUNTS_ALLOCATIONS
    assert(slabs_before >= 2 && slabs <= slabs_before + 1); // The writer may have one in hand, or not yet
    assert(after == before);
#else
    (void)slabs_before, (void)before, (void)after;
#endif
    hold = false;
    assert(Log::flush(20s));

    hold = true;
    std::vector<std::string> limits;
    for (int i = 0; i < 20; ++i) {
        limits.push_back(detail::iso_utc(std::chrono::system_clock::now()));
        Log::warn("time");
        limits.push_back(detail::iso_utc(std::chrono::system_clock::now()));
        std::this_thread::sleep_for(2ms);
    }
    std::this_thread::sleep_for(50ms);
    hold = false;
    assert(Log::flush(20s) && times.size() == 20);
    for (size_t i = 0; i < times.size(); ++i) {
        assert(limits[2 * i] <= times[i] && times[i] <= limits[2 * i + 1]);
        assert(times[i].size() >= std::string("2026-12-28T14:00:00.123456Z").size());
    }
    Log::clear_sinks();

    // A sink that logs, while calls wait for room
    config.when_full = WhenFull::Wait;
    config.queue_capacity = 64;
    Log::configure(config);
    count = 0;
    Log::add_sink([&](const LogRecord& record) {
        if (record.level == LogLevel::Info) Log::debug("from the sink");
        ++count;
    });
    std::vector<std::thread> callers;
    for (int t = 0; t < 4; ++t) callers.emplace_back([] { for (int i = 0; i < 2000; ++i) Log::info("full"); });
    for (auto& caller : callers) caller.join();
    while (count < 16000) std::this_thread::sleep_for(1ms);
    Log::clear_sinks();
    Log::shutdown();
}

static void test_missing_viewer() {
    using namespace logforge;
    namespace fs = std::filesystem;
    const auto folder = fs::temp_directory_path() / "lf_cpp_missing_viewer";
    fs::remove_all(folder);

    // With its short queue full, connecting takes long: two seconds on Windows, no end on Linux.
    detail::ensure_wsa();
    const auto viewer = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t size = sizeof(address);
    bool ready = bind(viewer, reinterpret_cast<sockaddr*>(&address), size) == 0 && listen(viewer, 1) == 0 &&
                 getsockname(viewer, reinterpret_cast<sockaddr*>(&address), &size) == 0;
    assert(ready);
    const std::string endpoint = "127.0.0.1:" + std::to_string(ntohs(address.sin_port));
    std::vector<detail::SocketHandle> waiting;
    for (auto client = detail::connect_tcp(endpoint); client != detail::kInvalidSocket; client = detail::connect_tcp(endpoint))
        waiting.push_back(client);

    LogConfig cfg;
    cfg.file_path = (folder / "app.ndjson").string();
    cfg.spool_dir = (folder / "spool").string();
    cfg.tcp_endpoint = endpoint;
    Log::clear_sinks();
    Log::configure(cfg);
    for (int i = 0; i < 50; ++i) Log::info("many", {{"I", int64_t(i)}});
    const auto started = std::chrono::steady_clock::now();
    Log::shutdown();
    assert(std::chrono::steady_clock::now() - started < std::chrono::seconds(8));
    for (const auto& file : {folder / "app.ndjson", folder / "spool" / "logforge-spool-tcp.ndjson"}) {
        std::ifstream in(file);
        std::string line;
        int next = 0;
        while (std::getline(in, line)) {
            ready = line.find("\"I\":" + std::to_string(next++) + "}") != std::string::npos;
            assert(ready);
        }
        assert(next == 50);
    }
    for (auto client : waiting) detail::close_socket(client);
    detail::close_socket(viewer);
    fs::remove_all(folder);
}

// Answers each of `answers` connections with one status line and returns the requests.
class HttpServer {
public:
    explicit HttpServer(std::vector<std::string> answers) : answers_(std::move(answers)) {
        logforge::detail::ensure_wsa();
        listener_ = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        assert(bind(listener_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        assert(listen(listener_, 16) == 0);
#ifdef _WIN32
        int size = sizeof(addr);
#else
        socklen_t size = sizeof(addr);
#endif
        assert(getsockname(listener_, reinterpret_cast<sockaddr*>(&addr), &size) == 0);
        port_ = ntohs(addr.sin_port);
        thread_ = std::thread([this] { run(); });
    }

    int port() const { return port_; }

    std::vector<std::string> finish() {
        thread_.join();
        logforge::detail::close_socket(listener_);
        return requests_;
    }

private:
    void run() {
        for (const auto& answer : answers_) {
            fd_set ready;
            FD_ZERO(&ready);
            FD_SET(listener_, &ready);
            timeval limit{};
            limit.tv_sec = 30;
            if (select(static_cast<int>(listener_) + 1, &ready, nullptr, nullptr, &limit) <= 0) return;
            auto client = accept(listener_, nullptr, nullptr);
            std::string request;
            char part[1024];
            while (request.size() < 4 || request.find("\r\n\r\n") == std::string::npos || request.back() != '\n' ||
                   request.compare(request.size() - 4, 4, "\r\n\r\n") == 0) {
                const auto n = recv(client, part, sizeof(part), 0);
                if (n <= 0) break;
                request.append(part, static_cast<size_t>(n));
            }
            requests_.push_back(request);
            const std::string text = "HTTP/1.1 " + answer + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            logforge::detail::send_all(client, text);
            logforge::detail::close_socket(client);
        }
    }

    std::vector<std::string> answers_;
    std::vector<std::string> requests_;
    logforge::detail::SocketHandle listener_ = logforge::detail::kInvalidSocket;
    int port_ = 0;
    std::thread thread_;
};

static void run_library_tests() {
    using namespace logforge;
    std::error_code ec;
    Log::clear_sinks();
    Log::shutdown();

    // Numbers keep all their digits
    for (double number : {0.1, 3.31, 123456789.125, 1.0 / 3.0, 1e300, -5e-324, 0.0, 42.0}) {
        assert(std::strtod(detail::number_text(number).c_str(), nullptr) == number);
    }
    assert(detail::number_text(3.31) == "3.31" && detail::number_text(1234567.5) == "1234567.5");

    // Tokens instead of secrets: values from Python's hmac module
    assert(detail::hmac_token("key", "pw-123") == "hmac:c93f14b9497db12a");
    assert(detail::hmac_token(std::string(70, 'k'), "3.31") == "hmac:4d5e0f82775d8000");
    {
        std::vector<LogRecord> seen;
        LogConfig cfg;
        cfg.redact_mode = RedactionMode::HmacHash;
        cfg.redact_hmac_key = "key";
        Log::configure(cfg);
        Log::add_sink([&](const LogRecord& r) { seen.push_back(r); }, LogLevel::Trace, nullptr, SinkThread::Caller);
        Log::info("hash", {{"password", std::string("pw-123")}});
        cfg.redact_mode = RedactionMode::Mask;
        Log::configure(cfg);
        Log::info("mask", {{"password", std::string("ab\xC3\xBC\xC3\xBC\xC3\xBC\xC3\xBC")}});
        assert(std::get<std::string>(seen.at(0).properties.at("password")) == "hmac:c93f14b9497db12a");
        assert(std::get<std::string>(seen.at(1).properties.at("password")) == "***\xC3\xBC\xC3\xBC\xC3\xBC\xC3\xBC");
        Log::clear_sinks();
    }

    // Levels per module: text anywhere in the name, and an off rule taken back
    {
        std::vector<std::string> seen;
        LogConfig cfg;
        cfg.filter_spec = "wrn,*codec*=dbg,Noisy=off";
        Log::configure(cfg);
        Log::add_sink([&](const LogRecord& r) { seen.push_back(r.message); }, LogLevel::Trace, nullptr, SinkThread::Caller);
        auto say = [](const char* message, const char* logger, LogLevel level) {
            Log::emit(level, message, std::nullopt, logger, std::nullopt, std::nullopt, {}, {});
        };
        say("inside", "app.Codec.h264", LogLevel::Debug);
        say("below", "app.other", LogLevel::Info);
        say("noisy", "Noisy", LogLevel::Fatal);
        Log::enable("noisy");
        say("quiet no more", "Noisy", LogLevel::Fatal);
        assert((seen == std::vector<std::string>{"inside", "quiet no more"}));
        Log::set_filter_spec("");
        Log::clear_sinks();
    }

    // The backtrace that keeps only what wasn't logged
    {
        std::vector<std::string> seen;
        LogConfig cfg;
        cfg.minimum_level = LogLevel::Warn;
        Log::configure(cfg);
        Log::add_sink([&](const LogRecord& r) { seen.push_back(r.message); }, LogLevel::Trace, nullptr, SinkThread::Caller);
        Log::enable_backtrace(2, LogLevel::Debug);
        Log::debug("d1");
        Log::debug("d2");
        Log::debug("d3");
        Log::info("above the level it keeps");
        Log::warn("w");
        Log::error("e");
        assert((seen == std::vector<std::string>{"w", "e", "d2", "d3"}));
        Log::enable_backtrace(2, LogLevel::Debug, false);
        Log::debug("d4");
        Log::error("e2");
        assert(seen.back() == "e2");
        assert(Log::dump_backtrace() == 1 && seen.back() == "d4");
        Log::disable_backtrace();
        Log::clear_sinks();
    }

    // One POST per record; what the server doesn't take waits in the spool and goes after the next record it takes
    {
        const auto spool = std::filesystem::temp_directory_path() / "logforge_cpp_http_spool";
        std::filesystem::remove_all(spool, ec);
        HttpServer server({"500 Down", "202 Accepted", "202 Accepted"});
        LogConfig cfg;
        cfg.http_endpoint = "http://127.0.0.1:" + std::to_string(server.port()) + "/logs";
        cfg.spool_dir = spool.string();
        Log::configure(cfg);
        Log::info("one");
        Log::info("two");
        Log::shutdown();
        const auto requests = server.finish();
        assert(requests.size() == 3);
        assert(requests[0].rfind("POST /logs HTTP/1.1\r\n", 0) == 0);
        assert(requests[0].find("\"message\":\"one\"") != std::string::npos);
        assert(requests[1].find("\"message\":\"two\"") != std::string::npos);
        assert(requests[2].find("\"message\":\"one\"") != std::string::npos);
        assert(!std::filesystem::exists(spool / "logforge-spool-http.ndjson"));
        std::filesystem::remove_all(spool, ec);
    }

    // Two threads can be in one sink at once, and removing it waits for both
    {
        Log::configure(LogConfig{});
        std::atomic<int> inside{0}, done{0};
        const auto id = Log::add_sink([&](const LogRecord&) {
            ++inside;
            for (int i = 0; i < 3000 && inside < 2; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(1));
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
            ++done;
        }, LogLevel::Trace, nullptr, SinkThread::Caller);
        std::thread a([] { Log::info("a"); });
        std::thread b([] { Log::info("b"); });
        for (int i = 0; i < 3000 && inside < 2; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(1));
        assert(inside == 2);
        assert(Log::remove_sink(id));
        assert(done == 2);
        a.join();
        b.join();
    }
}

static void run_unit_tests() {
    logforge::detail::ensure_wsa();

    // Spin up a loopback TCP server in the same process
    logforge::detail::SocketHandle listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    assert(listen_sock != logforge::detail::kInvalidSocket);

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    assert(bind(listen_sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    assert(listen(listen_sock, 4) == 0);

    sockaddr_in bound{};
#ifdef _WIN32
    int blen = sizeof(bound);
#else
    socklen_t blen = sizeof(bound);
#endif
    assert(getsockname(listen_sock, reinterpret_cast<sockaddr*>(&bound), &blen) == 0);
    int port = ntohs(bound.sin_port);

    std::vector<std::string> tcp_lines;
    std::thread server_thread([&] {
        // Waits for the connection, but not forever if none comes.
        fd_set ready;
        FD_ZERO(&ready);
        FD_SET(listen_sock, &ready);
        timeval limit{};
        limit.tv_sec = 30;
        if (select(static_cast<int>(listen_sock) + 1, &ready, nullptr, nullptr, &limit) <= 0) return;
        auto client = accept(listen_sock, nullptr, nullptr);
        if (client == logforge::detail::kInvalidSocket) return;
        std::string buf;
        char tmp[1024];
        while (true) {
            int n = recv(client, tmp, sizeof(tmp), 0);
            if (n <= 0) break;
            buf.append(tmp, static_cast<size_t>(n));
            size_t pos;
            while ((pos = buf.find('\n')) != std::string::npos) {
                auto line = buf.substr(0, pos);
                if (!line.empty()) tcp_lines.push_back(line);
                buf.erase(0, pos + 1);
            }
            if (tcp_lines.size() >= 2) break;
        }
        logforge::detail::close_socket(client);
    });

    auto temp_file = (std::filesystem::temp_directory_path() / "logforge_cpp_test.ndjson").string();
    std::error_code ec;
    std::filesystem::remove(temp_file, ec);

    std::vector<logforge::LogRecord> in_proc;
    logforge::Log::clear_sinks();
    logforge::Log::add_sink([&](const logforge::LogRecord& r) { in_proc.push_back(r); });

    logforge::LogConfig cfg;
    cfg.application = "CppTest";
    cfg.machine = "CPP-BOX";
    cfg.run_id = "run-cpp-1";
    cfg.file_path = temp_file;
    cfg.tcp_endpoint = "127.0.0.1:" + std::to_string(port);
    logforge::Log::configure(cfg);

    {
        auto sc = logforge::Log::scope({
            {"Language", std::string("cpp")},
            {"ClipNumber", int64_t(99)}
        });
        {
            auto st = logforge::Log::stage("CppDecode", {{"RequestId", std::string("req-cpp-1")}});
            std::this_thread::sleep_for(std::chrono::milliseconds(12));
            st.attach_artifact("screenshot", "C:\\temp\\cpp.png", "Cpp Frame");
        }
        logforge::Log::playwright_trace("Cpp trace", "C:\\temp\\cpp-trace.zip", "Cpp Trace");
    }

    assert(logforge::Log::flush(std::chrono::milliseconds(3000)));
    logforge::Log::shutdown();
    // The server may not have accepted yet, so the listener stays open until it is done.
    server_thread.join();
    logforge::detail::close_socket(listen_sock);

    logforge::Log::flush();
    assert(in_proc.size() == 2);
    assert(in_proc[0].stage == "CppDecode");
    assert(in_proc[0].elapsed_ms.has_value() && *in_proc[0].elapsed_ms >= 8.0);
    assert(std::get<int64_t>(in_proc[0].properties.at("ClipNumber")) == 99);
    assert(in_proc[1].artifacts.size() == 1 && in_proc[1].artifacts[0].kind == "playwright_trace");

    assert(tcp_lines.size() == 2);
    assert(tcp_lines[0].find("\"stage\":\"CppDecode\"") != std::string::npos);
    assert(tcp_lines[1].find("\"kind\":\"playwright_trace\"") != std::string::npos);

    std::ifstream ifs(temp_file);
    std::vector<std::string> file_lines;
    std::string fl;
    while (std::getline(ifs, fl)) {
        if (!fl.empty()) file_lines.push_back(fl);
    }
    assert(file_lines.size() == 2);
    std::filesystem::remove(temp_file, ec);

    // Verify correlation, metric, quantity, disabled fast path, stage failure, and concurrency
    std::vector<logforge::LogRecord> flagship;
    logforge::Log::clear_sinks();
    logforge::Log::add_sink([&](const logforge::LogRecord& r) { flagship.push_back(r); });
    logforge::Log::configure(logforge::LogConfig{});
    {
        auto corr = logforge::Log::correlation();
        LOGFORGE_INFO("C++ macro message");
        logforge::Log::metric("EncodeFps", 59.94, "fps", {{"ClipNumber", int64_t(12)}});
        logforge::Log::measurement("SupplyVoltage", 3.31, 0.01, "si.voltage", "V");
        {
            auto failing = logforge::Log::stage("FailingCppStage");
            failing.fail("simulated cpp error");
        }
    }
    logforge::Log::flush();
    assert(flagship.size() == 4);
    assert(flagship[0].properties.contains("TraceId") && flagship[0].properties.contains("SpanId"));
    assert(flagship[0].properties.contains("SourceLine"));
    assert(flagship[1].message.find("Metric EncodeFps=") != std::string::npos);
    assert(std::holds_alternative<logforge::QuantityValue>(flagship[2].properties.at("SupplyVoltage")));
    assert(flagship[3].level == logforge::LogLevel::Error);

    // Zero-eval disabled fast path over 100k calls
    int evals = 0;
    auto expensive = [&]() -> std::string { ++evals; return "expensive"; };
    logforge::Log::set_enabled(false);
    assert(!logforge::Log::is_any_enabled());
    for (int i = 0; i < 100000; ++i) {
        LOGFORGE_DEBUG(expensive());
        auto sc = logforge::Log::scope({{"k", int64_t(i)}});
        auto st = logforge::Log::stage("DisabledStage");
    }
    assert(evals == 0);

    // Re-enable and verify concurrent multi-thread sinks
    std::atomic<int> total{0};
    logforge::Log::clear_sinks();
    logforge::Log::add_sink([&](const logforge::LogRecord&) { total.fetch_add(1, std::memory_order_relaxed); });
    logforge::Log::set_enabled(true);
    std::vector<std::thread> workers;
    for (int t = 0; t < 4; ++t) {
        workers.emplace_back([&, t] {
            for (int i = 0; i < 200; ++i) {
                logforge::Log::info("mt", {{"T", int64_t(t)}, {"I", int64_t(i)}});
            }
        });
    }
    for (auto& w : workers) w.join();
    logforge::Log::flush();
    assert(total.load() == 800);
    logforge::Log::clear_sinks();

    // Flagship features: BoundLogger, catch_call, patcher, EnvFilter/enable/disable, filtered sinks, redaction
    {
        std::vector<logforge::LogRecord> fs;
        logforge::LogConfig fcfg;
        fcfg.application = "FlagshipCpp";
        fcfg.include_caller = true;
        logforge::Log::configure(fcfg);
        auto warn_id = logforge::Log::add_sink(
            [&](const logforge::LogRecord& r) { fs.push_back(r); },
            logforge::LogLevel::Warn,
            [](const logforge::LogRecord& r) {
                auto it = r.properties.find("Skip");
                return it == r.properties.end();
            });
        auto all_id = logforge::Log::add_sink([&](const logforge::LogRecord& r) { fs.push_back(r); });

        auto pid = logforge::Log::add_patcher([](logforge::LogRecord& rec) {
            rec.properties["Patched"] = true;
            rec.properties["token"] = std::string("patcher-secret");
        });

        logforge::Log::set_filter_spec("noisy=Error,worker=Debug,Warn");
        logforge::Log::disable("muted*");

        auto b_logger = logforge::Log::bind({{"Tenant", std::string("acme")}}, "worker.sub")
                         .bind({{"Clip", int64_t(7)}})
                         .with_caller();
        b_logger.debug("worker debug visible", {{"password", std::string("hunter2")}, {"api_key", std::string("k123")}, {"Safe", std::string("ok")}});
        b_logger.success("worker ok");

        auto noisy = logforge::Log::with_logger("noisy.child");
        noisy.warn("filtered by noisy=Error");
        noisy.error("noisy error passes");

        auto muted = logforge::Log::with_logger("muted.subsystem");
        muted.error("never emitted because disabled");

        logforge::Log::enable("muted*");
        muted.error("emitted after enable");

        // catch_call + catch_or + LOGFORGE_CATCH
        auto ok_val = logforge::Log::catch_call([]() -> int { return 42; });
        assert(ok_val.has_value() && *ok_val == 42);
        auto bad_val = logforge::Log::catch_call([]() -> int { throw std::runtime_error("boom"); }, "caught fn");
        assert(!bad_val.has_value());
        int fallback_val = logforge::Log::catch_or([]() -> int { throw std::runtime_error("fallback"); }, 99, "fallback fn");
        assert(fallback_val == 99);
        bool rethrown = false;
        try {
            logforge::Log::catch_call([]() { throw std::runtime_error("rethrow"); }, "rethrow ctx", true);
        } catch (const std::runtime_error&) {
            rethrown = true;
        }
        assert(rethrown);
        LOGFORGE_CATCH(throw std::runtime_error("macro boom"));
        b_logger.catch_call([]() { throw std::runtime_error("bound boom"); }, "bound caught");

        // Remove warn filtered sink and patcher
        assert(logforge::Log::remove_sink(warn_id));
        assert(!logforge::Log::remove_sink(999999));
        assert(logforge::Log::remove_patcher(pid));
        logforge::Log::clear_patchers();
        assert(logforge::Log::remove_sink(all_id));

        // Expected events in `fs`:
        // worker.sub debug (all_id) -> 1
        // worker.sub success (all_id) -> 2
        // noisy.child error (warn_id + all_id) -> +2 = 4
        // muted.subsystem error after enable (warn_id + all_id) -> +2 = 6
        // caught fn (warn_id + all_id) -> +2 = 8
        // fallback fn (warn_id + all_id) -> +2 = 10
        // rethrow ctx (warn_id + all_id) -> +2 = 12
        // macro boom (warn_id + all_id) -> +2 = 14
        // bound caught (warn_id + all_id) -> +2 = 16
        assert(fs.size() == 16);
        assert(std::get<std::string>(fs[0].properties.at("Tenant")) == "acme");
        assert(std::get<int64_t>(fs[0].properties.at("Clip")) == 7);
        assert(fs[0].properties.contains("SourceLine"));
        assert(std::get<bool>(fs[0].properties.at("Patched")) == true);
        assert(std::get<std::string>(fs[0].properties.at("password")) == "[REDACTED]");
        assert(std::get<std::string>(fs[0].properties.at("api_key")) == "[REDACTED]");
        assert(std::get<std::string>(fs[0].properties.at("token")) == "[REDACTED]");
        assert(std::get<std::string>(fs[0].properties.at("Safe")) == "ok");
        assert(std::get<std::string>(fs[1].properties.at("LogSubLevel")) == "Success");

        std::string pretty = logforge::detail::format_pretty_console(fs[1], true);
        assert(pretty.find("Success") != std::string::npos);

        logforge::Log::set_filter_spec("");
        logforge::Log::clear_sinks();
    }

    // Backtrace ring buffer + every_n + first_n + sampling + file_retention
    {
        std::vector<logforge::LogRecord> bt_recs;
        logforge::LogConfig bcfg;
        bcfg.application = "BtApp";
        bcfg.minimum_level = logforge::LogLevel::Warn;
        logforge::Log::configure(bcfg);
        logforge::Log::add_sink([&](const logforge::LogRecord& r) { bt_recs.push_back(r); });
        logforge::Log::enable_backtrace(3);

        for (int i = 0; i < 4; ++i) {
            logforge::Log::debug("buffered debug", {{"Idx", int64_t(i)}});
        }
        logforge::Log::flush();
        assert(bt_recs.empty());
        logforge::Log::error("boom triggers auto backtrace");
        logforge::Log::flush();
        assert(bt_recs.size() == 4);
        assert(std::get<int64_t>(bt_recs[0].properties.at("Idx")) == 1);
        assert(std::get<bool>(bt_recs[0].properties.at("Backtrace")) == true);
        assert(std::get<int64_t>(bt_recs[2].properties.at("Idx")) == 3);
        assert(bt_recs[3].level == logforge::LogLevel::Error);

        logforge::Log::debug("manual dump rec");
        assert(logforge::Log::dump_backtrace() == 1);
        logforge::Log::flush();
        assert(bt_recs.size() == 5);
        logforge::Log::disable_backtrace();

        // every_n and first_n (sampling_initial == 0)
        std::vector<logforge::LogRecord> rate_recs;
        logforge::Log::clear_sinks();
        logforge::Log::configure(logforge::LogConfig{});
        logforge::Log::add_sink([&](const logforge::LogRecord& r) { rate_recs.push_back(r); });
        for (int i = 0; i < 10; ++i) {
            LOGFORGE_EVERY_N(logforge::LogLevel::Info, 3, "every3", {"I", int64_t(i)});
        }
        for (int i = 0; i < 5; ++i) {
            LOGFORGE_FIRST_N(logforge::LogLevel::Info, 2, "first2", {"I", int64_t(i)});
        }
        logforge::Log::flush();
        assert(rate_recs.size() == 6);
        assert(std::get<int64_t>(rate_recs[0].properties.at("I")) == 0);
        assert(std::get<int64_t>(rate_recs[1].properties.at("I")) == 3);
        assert(std::get<int64_t>(rate_recs[2].properties.at("I")) == 6);
        assert(std::get<int64_t>(rate_recs[3].properties.at("I")) == 9);

        // zap sampling
        std::vector<logforge::LogRecord> samp_recs;
        logforge::LogConfig scfg;
        scfg.sampling_initial = 2;
        scfg.sampling_thereafter = 3;
        logforge::Log::clear_sinks();
        logforge::Log::configure(scfg);
        logforge::Log::add_sink([&](const logforge::LogRecord& r) { samp_recs.push_back(r); });
        for (int i = 0; i < 10; ++i) {
            logforge::Log::info("hot spam");
        }
        logforge::Log::flush();
        assert(samp_recs.size() == 4); // Two, then every third: the 5th and the 8th

        // file_retention pruning
        auto ret_dir = std::filesystem::temp_directory_path() / "logforge_cpp_ret_test";
        std::filesystem::remove_all(ret_dir, ec);
        std::filesystem::create_directories(ret_dir, ec);
        auto ret_file = (ret_dir / "app.ndjson").string();

        logforge::LogConfig rcfg;
        rcfg.file_path = ret_file;
        rcfg.max_file_bytes = 128;
        rcfg.file_retention = 2;
        rcfg.sampling_initial = 0;
        logforge::Log::clear_sinks();
        logforge::Log::configure(rcfg);
        for (int i = 0; i < 20; ++i) {
            LOGFORGE_SUCCESS("rotating line payload", {"Seq", int64_t(i)});
        }
        assert(logforge::Log::flush(std::chrono::milliseconds(3000)));
        logforge::Log::shutdown();

        size_t bak_count = 0;
        for (const auto& entry : std::filesystem::directory_iterator(ret_dir, ec)) {
            if (entry.path().extension() == ".bak") ++bak_count;
        }
        assert(bak_count > 0 && bak_count <= 2);
        std::filesystem::remove_all(ret_dir, ec);

        // v2: Mask redaction, log_template, apply_remote_filter_json, and SPSC deferred_async
        std::vector<logforge::LogRecord> mask_recs;
        logforge::LogConfig mcfg;
        mcfg.application = "CppV2Mask";
        mcfg.redact_enabled = true;
        mcfg.redact_mode = logforge::RedactionMode::Mask;
        logforge::Log::clear_sinks();
        logforge::Log::configure(mcfg);
        logforge::Log::add_sink([&](const logforge::LogRecord& r) { mask_recs.push_back(r); });
        logforge::Log::log_template(
            logforge::LogLevel::Info,
            "Deploy {Service} build {Build}",
            {{"Service", std::string("billing")}, {"Build", int64_t(42)}, {"api_key", std::string("secret-xyz-9999")}}
        );
        logforge::Log::flush();
        assert(mask_recs.size() == 1);
        assert(mask_recs[0].message == "Deploy billing build 42");
        assert(std::get<std::string>(mask_recs[0].properties.at("MessageTemplate")) == "Deploy {Service} build {Build}");
        const auto& masked_key = std::get<std::string>(mask_recs[0].properties.at("api_key"));
        assert(masked_key.find("***") != std::string::npos && masked_key.ends_with("9999"));

        assert(logforge::Log::apply_remote_filter_json(R"({"effectiveFilterSpec":"warn,Worker=debug"})"));
        mask_recs.clear();
        logforge::Log::with_logger("Worker").debug("worker-debug-visible");
        logforge::Log::with_logger("Other").debug("other-debug-filtered");
        logforge::Log::flush();
        assert(mask_recs.size() == 1 && mask_recs[0].message == "worker-debug-visible");

        auto def_dir = std::filesystem::temp_directory_path() / "logforge_cpp_deferred_test";
        std::filesystem::remove_all(def_dir, ec);
        std::filesystem::create_directories(def_dir, ec);
        auto def_file = (def_dir / "deferred.ndjson").string();
        logforge::LogConfig dcfg;
        dcfg.application = "CppSpsc";
        dcfg.minimum_level = logforge::LogLevel::Info;
        dcfg.file_path = def_file;
        dcfg.deferred_async = true;
        dcfg.sampling_initial = 0;
        logforge::Log::clear_sinks();
        logforge::Log::configure(dcfg);
        logforge::Log::info("spsc deferred event", {{"Seq", int64_t(123)}});
        assert(logforge::Log::flush(std::chrono::milliseconds(3000)));
        logforge::Log::shutdown();

        std::ifstream ifs(def_file);
        std::string all((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        assert(all.find("spsc deferred event") != std::string::npos);
        assert(all.find("\"Seq\":123") != std::string::npos);
        std::filesystem::remove_all(def_dir, ec);

        // Directed mutation boundary checks: prefix separator boundary, sampling_thereafter=0, NaN/Inf JSON safety
        std::vector<logforge::LogRecord> edge_recs;
        logforge::LogConfig ecfg;
        ecfg.application = "CppEdge";
        ecfg.filter_spec = "auth=Off,Info";
        ecfg.sampling_initial = 2;
        ecfg.sampling_thereafter = 0;
        logforge::Log::clear_sinks();
        logforge::Log::configure(ecfg);
        logforge::Log::add_sink([&](const logforge::LogRecord& r) { edge_recs.push_back(r); });
        logforge::Log::with_logger("auth").info("auth-blocked");
        logforge::Log::with_logger("auth.login").info("auth-login-blocked");
        logforge::Log::with_logger("author").info("author-allowed");
        logforge::Log::flush();
        assert(edge_recs.size() == 1 && edge_recs[0].message == "author-allowed");

        edge_recs.clear();
        for (int i = 0; i < 6; ++i) {
            logforge::Log::info("cpp-cap2");
        }
        logforge::Log::flush();
        assert(edge_recs.size() == 2);

        logforge::Log::info("cpp-nan-json", {
            {"BadF", std::numeric_limits<double>::quiet_NaN()},
            {"InfF", std::numeric_limits<double>::infinity()}
        });
        logforge::Log::flush();
        auto nan_json = logforge::detail::serialize_record(edge_recs.back());
        assert(nan_json.find("\"BadF\":null") != std::string::npos);
        assert(nan_json.find("\"InfF\":null") != std::string::npos);
        logforge::Log::set_filter_spec("");
    }

    logforge::Log::clear_sinks();

    // The writer takes records in batches: all of them, in order, with the settings of the moment they were made
    {
        auto dir = std::filesystem::temp_directory_path() / "logforge_cpp_batch_test";
        std::filesystem::remove_all(dir, ec);
        auto file = (dir / "made" / "batch.ndjson").string();
        auto read_lines = [&] {
            std::vector<std::string> lines;
            std::ifstream in(file);
            for (std::string line; std::getline(in, line);) lines.push_back(line);
            return lines;
        };
        logforge::LogConfig cfg;
        cfg.application = "CppBatch";
        cfg.file_path = file;
        cfg.queue_capacity = 1 << 20;
        cfg.max_file_bytes = 1ULL << 30;
        cfg.sampling_initial = 0;
        logforge::Log::configure(cfg);
        const int count = 20000;
        for (int i = 0; i < count; ++i) {
            if (i == count / 2) logforge::Log::set_run_id("second-half");
            logforge::Log::info("batched", {{"Seq", int64_t(i)}, {"token", std::string("secret-" + std::to_string(i))}});
        }
        assert(logforge::Log::flush(std::chrono::milliseconds(20000)));
        auto lines = read_lines();
        assert(lines.size() == static_cast<size_t>(count));
        for (int i = 0; i < count; ++i) {
            const auto& line = lines[static_cast<size_t>(i)];
            const auto seq = line.find("\"Seq\":" + std::to_string(i));
            assert(seq != std::string::npos);
            assert(line.find("secret-") == std::string::npos);
            assert((line.find("second-half") != std::string::npos) == (i >= count / 2));
        }

        // A single record needs no company and no flush() to reach the file
        logforge::Log::info("alone");
        bool found = false;
        for (int i = 0; i < 500 && !found; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            found = read_lines().size() == static_cast<size_t>(count) + 1;
        }
        assert(found);
        logforge::Log::set_run_id(std::nullopt);
        logforge::Log::shutdown();

        // The smallest queue wakes the writer before it is full
        const auto context = std::make_shared<const logforge::detail::RecordContext>();
        logforge::detail::Dispatcher small([&] {
            logforge::LogConfig c;
            c.file_path = (dir / "small.ndjson").string();
            c.queue_capacity = 1;
            return c;
        }());
        for (int i = 0; i < 40; ++i) {
            for (int k = 0; k < 40; ++k) small.enqueue({}, context, false);
            assert(small.flush(std::chrono::milliseconds(5000)));
        }
        assert(small.dropped_count() == 0);
        small.shutdown();
        std::filesystem::remove_all(dir, ec);
    }

    // Sinks run on the writer's thread, or in the caller's when they ask for it
    {
        using namespace std::chrono_literals;
        logforge::LogConfig cfg;
        cfg.application = "CppSinks";
        cfg.queue_capacity = 64;
        cfg.when_full = logforge::WhenFull::Wait;
        logforge::Log::configure(cfg);
        const auto here = std::this_thread::get_id();
        std::atomic<int> on_writer{0}, on_caller{0}, filtered{0};
        logforge::Log::add_sink([&](const auto&) { on_writer += std::this_thread::get_id() != here; }, logforge::LogLevel::Info,
                                [&](const auto& r) { filtered += std::this_thread::get_id() != here; return r.message != "skip"; });
        logforge::Log::add_sink([&](const auto&) { on_caller += std::this_thread::get_id() == here; }, logforge::LogLevel::Warn, nullptr,
                                logforge::SinkThread::Caller);
        logforge::Log::debug("below both");
        logforge::Log::info("skip");
        logforge::Log::warn("both");
        assert(on_caller == 1);
        assert(logforge::Log::flush());
        assert(on_caller == 1 && on_writer == 1 && filtered == 2);
        logforge::Log::clear_sinks();

        // With WhenFull::Wait nothing is lost and each thread's records stay in order, also when a slow sink holds up the writer
        const auto dropped = logforge::Log::dropped_count();
        std::vector<int64_t> next(4, 0);
        logforge::Log::add_sink([&](const auto& r) {
            const auto who = static_cast<size_t>(std::get<int64_t>(r.properties.at("Who")));
            assert(std::get<int64_t>(r.properties.at("Seq")) == next[who]++);
            if (next[who] % 256 == 0) std::this_thread::sleep_for(1ms);
        });
        std::vector<std::thread> threads;
        for (int who = 0; who < 4; ++who) {
            threads.emplace_back([who] {
                for (int i = 0; i < 2000; ++i) logforge::Log::info("ordered", {{"Who", int64_t(who)}, {"Seq", int64_t(i)}});
            });
        }
        for (auto& t : threads) t.join();
        assert(logforge::Log::flush(20000ms));
        for (auto n : next) assert(n == 2000);
        assert(logforge::Log::dropped_count() == dropped);
        logforge::Log::clear_sinks();

        // A sink may log, throw and remove itself, and flush() in it doesn't wait for itself
        std::atomic<int> echoes{0};
        logforge::Log::add_sink([&](const auto& r) {
            assert(!logforge::Log::flush());
            if (r.message == "echo") ++echoes;
            else for (int i = 0; i < 200; ++i) logforge::Log::info("echo");
            if (r.message == "echo") throw std::runtime_error("expected by the test");
        });
        logforge::Log::info("first");
        while (echoes < 200) std::this_thread::sleep_for(1ms);
        logforge::Log::clear_sinks();
        uint64_t own_id = 0;
        std::atomic<int> once{0};
        own_id = logforge::Log::add_sink([&](const auto&) { ++once; logforge::Log::remove_sink(own_id); });
        logforge::Log::info("a");
        logforge::Log::info("b");
        assert(logforge::Log::flush());
        assert(once == 1);

        // Once clear_sinks() returns, the sink isn't called: what it uses can go
        for (int round = 0; round < 50; ++round) {
            auto used = std::make_unique<std::vector<std::string>>();
            std::atomic<bool> stop{false};
            logforge::Log::add_sink([list = used.get()](const auto& r) { list->push_back(r.message); });
            logforge::Log::info("before");
            std::thread other([&] { while (!stop) logforge::Log::info("other"); });
            logforge::Log::clear_sinks();
            assert(!used->empty());
            used.reset();
            stop = true;
            other.join();
        }

#ifdef _WIN32
        // The writer has normal priority exactly while somebody waits for it
        {
            cfg.writer_priority = logforge::WriterPriority::Lowest;
            logforge::Log::configure(cfg);
            std::atomic<int> before{-99}, during{-99};
            logforge::Log::add_sink([&](const auto& r) {
                before = GetThreadPriority(GetCurrentThread());
                if (r.message != "wait") return;
                for (int i = 0; i < 5000 && during != THREAD_PRIORITY_NORMAL; ++i) {
                    std::this_thread::sleep_for(1ms);
                    during = GetThreadPriority(GetCurrentThread());
                }
            });
            logforge::Log::info("wait");
            while (before == -99) std::this_thread::sleep_for(1ms);
            assert(before == THREAD_PRIORITY_LOWEST);
            assert(logforge::Log::flush(20000ms));
            assert(during == THREAD_PRIORITY_NORMAL);
            before = -99;
            logforge::Log::error("after");
            while (before == -99) std::this_thread::sleep_for(1ms);
            assert(before == THREAD_PRIORITY_LOWEST);
            logforge::Log::clear_sinks();
        }
#endif

        // The oldest records go first when that is asked for, and are counted; a sink may end the logging
        cfg.when_full = logforge::WhenFull::DropOldest;
        logforge::Log::configure(cfg);
        std::atomic<bool> hold{true};
        std::vector<int64_t> kept;
        logforge::Log::add_sink([&](const auto& r) {
            while (hold) std::this_thread::sleep_for(1ms);
            kept.push_back(std::get<int64_t>(r.properties.at("Seq")));
        });
        const int sent = 1000;
        for (int i = 0; i < sent; ++i) logforge::Log::info("many", {{"Seq", int64_t(i)}});
        const auto lost = logforge::Log::dropped_count();
        hold = false;
        assert(logforge::Log::flush());
        assert(lost > 0 && kept.size() + lost == static_cast<size_t>(sent) && kept.back() == sent - 1);
        assert(std::is_sorted(kept.begin(), kept.end()));
        logforge::Log::clear_sinks();
        std::atomic<bool> ended{false};
        logforge::Log::add_sink([&](const auto&) { logforge::Log::shutdown(); ended = true; });
        logforge::Log::info("end");
        while (!ended) std::this_thread::sleep_for(1ms);
        logforge::Log::clear_sinks();
    }

    // Slice C: GZip rotation, max_total_bytes pruning, offline TCP spool, and exit flush hook
    {
        auto gz_dir = std::filesystem::temp_directory_path() / "logforge_cpp_gz_test";
        auto spool_dir = gz_dir / "spool";
        std::filesystem::remove_all(gz_dir, ec);
        std::filesystem::create_directories(gz_dir, ec);
        auto gz_log = (gz_dir / "app.ndjson").string();

        logforge::LogConfig gcfg;
        gcfg.application = "CppGzTest";
        gcfg.file_path = gz_log;
        gcfg.max_file_bytes = 160;
        gcfg.file_retention = 20;
        gcfg.compress_rotated_files = true;
        gcfg.roll_interval = logforge::RollInterval::Hourly;
        gcfg.max_total_bytes = 600;
        gcfg.spool_dir = spool_dir.string();
        gcfg.tcp_endpoint = "127.0.0.1:1";
        gcfg.flush_on_exit = true;
        logforge::Log::clear_sinks();
        logforge::Log::configure(gcfg);
        for (int i = 0; i < 10; ++i) {
            logforge::Log::info("cpp-gz-" + std::to_string(i) + "-" + std::string(120, 'X'));
        }
        logforge::Log::flush();
        logforge::Log::shutdown();

        size_t gz_count = 0;
        uint64_t total_gz = 0;
        for (const auto& entry : std::filesystem::directory_iterator(gz_dir, ec)) {
            auto ename = entry.path().filename().string();
            if (ename.size() > 7 && ename.substr(ename.size() - 7) == ".bak.gz") {
                std::ifstream ifs(entry.path(), std::ios::binary);
                std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
                assert(bytes.size() >= 18 && bytes[0] == 0x1F && bytes[1] == 0x8B && bytes[2] == 0x08);
                total_gz += bytes.size();
                ++gz_count;
            }
        }
        assert(gz_count >= 1);
        assert(total_gz <= 600);
        auto spool_file = spool_dir / "logforge-spool-tcp.ndjson";
        assert(std::filesystem::exists(spool_file, ec));

        // Verify crc32 + gzip_compress_bytes helper directly
        std::string sample = "LogForge RFC1951/1952 test payload! LogForge RFC1951/1952 test payload!";
        std::vector<uint8_t> sbytes(sample.begin(), sample.end());
        auto compressed = logforge::detail::gzip_compress_bytes(sbytes);
        assert(compressed.size() >= 18 && compressed[0] == 0x1F && compressed[1] == 0x8B && compressed[2] == 0x08);
        assert(compressed.size() < sbytes.size() + 18);

        std::filesystem::remove_all(gz_dir, ec);
    }

    // Circular size-limited logs + low-priority buffered async writer
    {
        auto circ_dir = std::filesystem::temp_directory_path() / "logforge_cpp_circ_test";
        std::filesystem::remove_all(circ_dir, ec);
        std::filesystem::create_directories(circ_dir, ec);
        auto circ_log = (circ_dir / "circ.ndjson").string();

        logforge::LogConfig ccfg;
        ccfg.application = "CppCirc";
        ccfg.file_path = circ_log;
        ccfg.circular_max_bytes = 4096;
        ccfg.circular_segments = 4;
        ccfg.queue_capacity = 1024;
        ccfg.file_buffer_bytes = 64 * 1024;
        ccfg.flush_interval_ms = 200;
        ccfg.writer_priority = logforge::WriterPriority::Lowest;
        logforge::Log::clear_sinks();
        logforge::Log::configure(ccfg);
        for (int i = 0; i < 60; ++i) {
            logforge::Log::info("cpp-circ-" + std::to_string(i) + "-" + std::string(220, 'C'));
        }
        assert(logforge::Log::flush(std::chrono::milliseconds(5000)));
        logforge::Log::shutdown();

        size_t file_count = 0;
        uint64_t total_bytes = 0;
        for (const auto& entry : std::filesystem::directory_iterator(circ_dir, ec)) {
            auto ename = entry.path().filename().string();
            if (ename.rfind("circ.ndjson", 0) == 0) {
                ++file_count;
                total_bytes += std::filesystem::file_size(entry.path(), ec);
            }
        }
        assert(file_count >= 2 && file_count <= 4);
        assert(total_bytes <= 4096 + 4 * 450); // Each file may end one record late
        std::ifstream active_ifs(circ_log);
        std::string active_txt((std::istreambuf_iterator<char>(active_ifs)), std::istreambuf_iterator<char>());
        assert(active_txt.find("cpp-circ-59-") != std::string::npos);
        std::filesystem::remove_all(circ_dir, ec);
    }

    test_missing_viewer();
    std::cout << "PASS: All C++20 LogForge static logger tests passed.\n";
}

int main(int argc, char** argv) {
    // Also supports --tcp host:port [--screenshot path] and --emit-gz-dir <dir> for cross-language E2E runs.
    std::string tcp_ep;
    std::string shot = "cpp-demo.png";
    std::string emit_gz_dir;
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string(argv[i]) == "--tcp") tcp_ep = argv[i + 1];
        else if (std::string(argv[i]) == "--screenshot") shot = argv[i + 1];
        else if (std::string(argv[i]) == "--emit-gz-dir") emit_gz_dir = argv[i + 1];
    }

    if (!emit_gz_dir.empty()) {
        std::error_code ec;
        std::filesystem::create_directories(emit_gz_dir, ec);
        auto log_path = (std::filesystem::path(emit_gz_dir) / "cpp_interop.ndjson").string();
        logforge::LogConfig cfg;
        cfg.application = "CppInterop";
        cfg.file_path = log_path;
        cfg.max_file_bytes = 120;
        cfg.file_retention = 5;
        cfg.compress_rotated_files = true;
        logforge::Log::configure(cfg);
        for (int i = 0; i < 6; ++i) {
            logforge::Log::info("cpp-interop-gz-" + std::to_string(i) + "-" + std::string(90, 'Z'));
        }
        logforge::Log::flush();
        logforge::Log::shutdown();
        return 0;
    }

    if (!tcp_ep.empty()) {
        logforge::LogConfig cfg;
        cfg.application = "CppWorker";
        cfg.machine = "WIN-CPP-01";
        cfg.run_id = "run-cpp-e2e";
        cfg.tcp_endpoint = tcp_ep;
        logforge::Log::configure(cfg);

        auto sc = logforge::Log::scope({
            {"Language", std::string("cpp")},
            {"PageId", std::string("page-cpp-1")},
            {"ClipNumber", int64_t(109)}
        });
        {
            auto st = logforge::Log::stage("CppFilter", {{"RequestId", std::string("req-cpp-109")}});
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            st.attach_artifact("screenshot", shot, "Cpp Frame");
        }
        logforge::Log::info("C++20 worker completed clip");
        logforge::Log::flush();
        logforge::Log::shutdown();
        return 0;
    }

    run_library_tests();
    run_unit_tests();
    test_nested_values();
    test_queue_memory_and_times();
    return 0;
}
