#undef NDEBUG // The checks are asserts, in a Release build too
#include "logforge26.hpp"

#include <cassert>
#include <chrono>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace livebarn {

enum class PipelineState {
    Idle = 0,
    Capturing = 1,
    Encoding = 2
};

struct PowerRail {
    double voltage_v = 3.31;
    bool healthy = true;
};

struct Telemetry {
    PipelineState state = PipelineState::Encoding;
    PowerRail power{};
    logforge::QuantityValue rail_current{"si.current", 0.42, "A", 0.005};
    std::string api_key = "CANARY_CPP26_SECRET";
    std::optional<std::string> note = std::nullopt;
};

class Capture {
public:
    static void decode_clip(int clip_id, double ms) {
        auto st = logforge::v26::Log26::auto_stage();
        logforge::v26::Log26::info("Decoded clip {} in {:.1f}ms", clip_id, ms);
    }
};

} // namespace livebarn

LOGFORGE26_REFLECT_ENUM(livebarn::PipelineState,
    LOGFORGE26_ENUMERATOR(Idle)
    LOGFORGE26_ENUMERATOR(Capturing)
    LOGFORGE26_ENUMERATOR(Encoding)
)

LOGFORGE26_REFLECT_STRUCT(livebarn::PowerRail,
    LOGFORGE26_FIELD(voltage_v)
    LOGFORGE26_FIELD(healthy)
)

LOGFORGE26_REFLECT_STRUCT(livebarn::Telemetry,
    LOGFORGE26_FIELD(state)
    LOGFORGE26_FIELD(power)
    LOGFORGE26_FIELD(rail_current)
    LOGFORGE26_FIELD(api_key)
    LOGFORGE26_FIELD(note)
)

struct CountedFormatArg {
    int* counter = nullptr;
};

template <>
struct std::formatter<CountedFormatArg> {
    constexpr auto parse(std::format_parse_context& ctx) { return ctx.begin(); }
    auto format(const CountedFormatArg& v, std::format_context& ctx) const {
        if (v.counter) ++(*v.counter);
        return std::format_to(ctx.out(), "counted");
    }
};

// Compile-time assertions on signature, type name, and enumerator reflection
namespace lf_r = logforge::v26::reflect;
static_assert(lf_r::parse_function_signature("void __cdecl livebarn::Capture::decode_clip(int,double)").qualified == "livebarn::Capture::decode_clip");
static_assert(lf_r::parse_function_signature("void __cdecl livebarn::Capture::decode_clip(int,double)").short_name == "decode_clip");
static_assert(lf_r::parse_function_signature("static inline int* ns::Box<int, char>::get(void) const").qualified == "ns::Box<int, char>::get");
static_assert(lf_r::parse_function_signature("static inline int* ns::Box<int, char>::get(void) const").short_name == "get");
static_assert(lf_r::parse_function_signature("void ns::run<int, double>(int)").qualified == "ns::run");
static_assert(lf_r::parse_function_signature("void ns::run<int, double>(int)").short_name == "run");
static_assert(lf_r::parse_function_signature("int main(int, char**)").short_name == "main");
static_assert(lf_r::enum_value_name<livebarn::PipelineState::Encoding>() == "Encoding");
static_assert(lf_r::type_name<livebarn::Telemetry>().find("Telemetry") != std::string_view::npos);
static_assert(lf_r::enum_to_string(livebarn::PipelineState::Capturing) == "Capturing");

int main() {
    std::vector<logforge::LogRecord> recs;
    logforge::LogConfig cfg;
    cfg.application = "Cpp26App";
    cfg.minimum_level = logforge::LogLevel::Trace;
    cfg.redact_enabled = true;
    logforge::Log::clear_sinks();
    logforge::Log::configure(cfg);
    logforge::Log::add_sink([&](const logforge::LogRecord& r) { recs.push_back(r); });

    // 1. Format string + reflected FunctionName / QualifiedFunction + auto_stage
    livebarn::Capture::decode_clip(42, 12.5);
    logforge::Log::flush();
    assert(recs.size() == 2);
    assert(recs[0].message == "Decoded clip 42 in 12.5ms");
    assert(std::get<std::string>(recs[0].properties.at("FunctionName")) == "decode_clip");
    assert(std::get<std::string>(recs[0].properties.at("QualifiedFunction")) == "livebarn::Capture::decode_clip");
    assert(recs[0].properties.contains("SourceColumn"));
    assert(recs[1].stage == "livebarn::Capture::decode_clip");
    assert(std::get<std::string>(recs[1].properties.at("FunctionName")) == "decode_clip");

    // 2. Reflected nested struct + enum + QuantityValue + std::optional + redaction
    recs.clear();
    livebarn::Telemetry tel;
    logforge::v26::Log26::info_struct("Telemetry snapshot", tel);
    logforge::Log::flush();
    assert(recs.size() == 1);
    const auto& p = recs[0].properties;
    assert(std::get<std::string>(p.at("StructType")).find("Telemetry") != std::string::npos);
    assert(std::get<std::string>(p.at("state")) == "Encoding");
    assert(std::get<double>(p.at("power.voltage_v")) == 3.31);
    assert(std::get<bool>(p.at("power.healthy")) == true);
    assert(std::holds_alternative<logforge::QuantityValue>(p.at("rail_current")));
    assert(std::get<std::string>(p.at("api_key")) == "[REDACTED]");
    assert(std::holds_alternative<std::monostate>(p.at("note")));

    // 3. Success helper + stacktrace capture
    recs.clear();
    logforge::v26::Log26::success("Ready build {}", 2026);
    logforge::Log::flush();
    assert(recs.size() == 1);
    assert(std::get<std::string>(recs[0].properties.at("LogSubLevel")) == "Success");

    logforge::v26::Log26::error_with_trace("Stack capture check");
    logforge::Log::flush();
    assert(recs.size() == 2);
#if LOGFORGE_HAS_STACKTRACE
    assert(recs[1].exception.has_value() && !recs[1].exception->empty());
#endif

#if LOGFORGE_HAS_EXPECTED
    // 4. std::expected inspection and exception wrapping
    recs.clear();
    std::expected<int, std::string> ok_exp(77);
    auto passed = logforge::v26::Log26::inspect_expected(ok_exp, "should not log");
    assert(passed.has_value() && *passed == 77);
    logforge::Log::flush();
    assert(recs.empty());

    std::expected<int, std::string> bad_exp = std::unexpected(std::string("disk full"));
    auto failed = logforge::v26::Log26::inspect_expected(bad_exp, "Write clip failed");
    assert(!failed.has_value() && failed.error() == "disk full");
    logforge::Log::flush();
    assert(recs.size() == 1);
    assert(recs[0].level == logforge::LogLevel::Error);
    assert(recs[0].exception == "disk full");
    assert(std::get<std::string>(recs[0].properties.at("FunctionName")) == "main");

    auto caught = logforge::v26::Log26::catch_expected([]() -> int {
        throw std::runtime_error("caught-exp-boom");
    }, "Caught lambda");
    assert(!caught.has_value() && caught.error() == "caught-exp-boom");
    logforge::Log::flush();
    assert(recs.size() == 2);
    assert(recs[1].exception == "caught-exp-boom");
#endif

    // 5. Disabled fast-path gate (0 formatting / 0 argument evaluation)
    recs.clear();
    int evals = 0;
    int fmt_calls = 0;
    auto expensive = [&]() -> int { ++evals; return 999; };
    logforge::Log::set_enabled(false);
    logforge::v26::Log26::info("Skipped formatted message {}", CountedFormatArg{&fmt_calls});
    for (int i = 0; i < 10000; ++i) {
        LOGFORGE26_DEBUG("Never eval {}", expensive());
    }
    assert(fmt_calls == 0);
    assert(evals == 0);
    assert(recs.empty());

    logforge::Log::clear_sinks();
    logforge::Log::shutdown();

    std::cout << "PASS: All C++26 LogForge static reflection logger tests passed (native_reflection="
              << (logforge::v26::Log26::has_native_reflection ? 1 : 0) << ").\n";
    return 0;
}
