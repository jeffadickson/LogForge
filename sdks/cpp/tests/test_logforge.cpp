#include "logforge.hpp"

#include <cassert>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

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
    logforge::detail::close_socket(listen_sock);
    server_thread.join();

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
    assert(total.load() == 800);
    logforge::Log::clear_sinks();

    std::cout << "PASS: All C++20 LogForge static logger tests passed.\n";
}

int main(int argc, char** argv) {
    // Also supports --tcp host:port [--screenshot path] for cross-language E2E runs.
    std::string tcp_ep;
    std::string shot = "cpp-demo.png";
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string(argv[i]) == "--tcp") tcp_ep = argv[i + 1];
        else if (std::string(argv[i]) == "--screenshot") shot = argv[i + 1];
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

    run_unit_tests();
    return 0;
}
