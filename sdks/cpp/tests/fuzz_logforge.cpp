#include "logforge.hpp"

#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <vector>

static bool validate_strict_json_line(const std::string& line, std::string& err) {
    if (line.size() < 2 || line.front() != '{' || line.back() != '}') {
        err = "Not a JSON object";
        return false;
    }
    for (unsigned char c : line) {
        if (c < 0x20) {
            err = "Unescaped control char in JSON";
            return false;
        }
    }
    if (line.find(":nan") != std::string::npos || line.find(":NaN") != std::string::npos ||
        line.find(":inf") != std::string::npos || line.find(":-inf") != std::string::npos) {
        err = "Non-finite float token in JSON";
        return false;
    }
    return true;
}

int main(int argc, char** argv) {
    int duration_secs = 15;
    if (argc > 1) {
        int parsed = std::atoi(argv[1]);
        if (parsed >= 1 && parsed <= 3600) duration_secs = parsed;
    }

    const std::string canary = "CANARY_SECRET_CPP_XYZ_987";
    auto fuzz_dir = std::filesystem::temp_directory_path() / "logforge_cpp_fuzz_out";
    std::error_code ec;
    std::filesystem::remove_all(fuzz_dir, ec);
    std::filesystem::create_directories(fuzz_dir, ec);
    auto ndjson_path = (fuzz_dir / "fuzz.ndjson").string();

    std::atomic<uint64_t> total_ops{0};
    std::atomic<uint64_t> failures{0};
    std::mutex err_mu;
    std::vector<std::string> err_samples;

    auto record_failure = [&](const std::string& msg) {
        failures.fetch_add(1, std::memory_order_relaxed);
        std::lock_guard<std::mutex> lk(err_mu);
        if (err_samples.size() < 20) err_samples.push_back(msg);
    };

    logforge::LogConfig cfg;
    cfg.application = "CppFuzz";
    cfg.minimum_level = logforge::LogLevel::Warn;
    cfg.file_path = ndjson_path;
    cfg.max_file_bytes = 4096;
    cfg.file_retention = 3;
    cfg.redact_enabled = true;
    cfg.include_caller = true;
    cfg.queue_capacity = 512;
    logforge::Log::clear_sinks();
    logforge::Log::clear_patchers();
    logforge::Log::configure(cfg);

    logforge::Log::add_sink([&](const logforge::LogRecord& r) {
        for (const auto& sk : {"password", "api_key", "token", "secret"}) {
            if (auto it = r.properties.find(sk); it != r.properties.end()) {
                if (std::holds_alternative<std::string>(it->second)) {
                    const auto& s = std::get<std::string>(it->second);
                    if (s.find(canary) != std::string::npos) {
                        record_failure("Canary leak in redacted property");
                    }
                }
            }
        }
        auto json = logforge::detail::serialize_record(r);
        std::string verr;
        if (!validate_strict_json_line(json, verr)) {
            record_failure(verr + ": " + json);
        }
    });
    logforge::Log::enable_backtrace(16);

    std::atomic<bool> stop{false};
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(duration_secs);

    auto worker = [&](uint64_t seed) {
        std::mt19937_64 rng(seed);
        const char* mods[] = {"auth", "auth.login", "author", "db", "worker"};
        uint64_t local_ops = 0;
        while (!stop.load(std::memory_order_relaxed) && std::chrono::steady_clock::now() < deadline) {
            uint64_t act = rng() % 9;
            const char* mod = mods[rng() % 5];
            auto b = logforge::Log::bind({
                {"Tenant", std::string("cpp-t")},
                {"password", canary},
                {"token", int64_t(999111)},
                {"WeirdDouble", std::numeric_limits<double>::quiet_NaN()},
                {"InfDouble", std::numeric_limits<double>::infinity()},
                {"Ctrl", std::string("x\x01\x02\ny")}
            }, mod);

            if (act == 0) {
                b.debug("buffered bt msg", {{"Idx", static_cast<int64_t>(local_ops)}});
            } else if (act == 1) {
                b.error("cpp fuzz err", std::string("err-detail"), {{"api_key", canary}});
            } else if (act == 2) {
                b.success("cpp fuzz ok");
            } else if (act == 3) {
                LOGFORGE_EVERY_N(logforge::LogLevel::Warn, 4, "ev4", {"I", static_cast<int64_t>(local_ops)});
                LOGFORGE_FIRST_N(logforge::LogLevel::Warn, 3, "fn3", {"I", static_cast<int64_t>(local_ops)});
            } else if (act == 4) {
                auto sc = logforge::Log::scope({{"ScopeIdx", static_cast<int64_t>(local_ops)}});
                auto st = b.stage("FuzzCppStage");
                if (rng() % 3 == 0) st.fail("sim fail");
            } else if (act == 5) {
                LOGFORGE_CATCH(if (rng() % 2 == 0) throw std::runtime_error("fuzz catch"));
            } else if (act == 6) {
                logforge::Log::set_filter_spec((rng() % 2 == 0) ? "auth=Error,worker=Debug,Warn" : "");
            } else if (act == 7) {
                if (rng() % 2 == 0) logforge::Log::disable("db");
                else logforge::Log::enable("db");
            } else {
                logforge::Log::clear_patchers();
                logforge::Log::add_patcher([&](logforge::LogRecord& rec) {
                    rec.properties["secret"] = canary;
                });
                if (rng() % 4 == 0) logforge::Log::clear_patchers();
                logforge::Log::quantity("Voltage", std::numeric_limits<double>::quiet_NaN(), "si.voltage", "V");
            }
            ++local_ops;
        }
        total_ops.fetch_add(local_ops, std::memory_order_relaxed);
    };

    std::vector<std::thread> threads;
    for (int i = 0; i < 4; ++i) threads.emplace_back(worker, 0xC000ULL + static_cast<uint64_t>(i));

    std::this_thread::sleep_for(std::chrono::seconds(duration_secs));
    stop.store(true, std::memory_order_relaxed);
    for (auto& t : threads) t.join();

    logforge::Log::flush(std::chrono::milliseconds(3000));
    logforge::Log::shutdown();
    logforge::Log::clear_sinks();
    logforge::Log::clear_patchers();
    logforge::Log::disable_backtrace();

    for (const auto& entry : std::filesystem::directory_iterator(fuzz_dir, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        std::ifstream ifs(entry.path());
        std::string line;
        while (std::getline(ifs, line)) {
            if (line.empty()) continue;
            std::string verr;
            if (!validate_strict_json_line(line, verr)) {
                record_failure("Disk file JSON check failed: " + verr);
            }
        }
    }
    std::filesystem::remove_all(fuzz_dir, ec);

    std::cout << "[Fuzz-C++20] Completed " << duration_secs << "s | TotalOps=" << total_ops.load()
              << " | Failures=" << failures.load() << "\n";
    for (const auto& s : err_samples) {
        std::cout << "  [FAILURE] " << s << "\n";
    }
    return failures.load() == 0 ? 0 : 1;
}
