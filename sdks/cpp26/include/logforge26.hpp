#pragma once

// Zero-dependency C++26 Static Reflection Logger SDK for LogForge.
// Uses native P2996 reflection (<meta>, ^^, [: :], template for) when available
// (LOGFORGE_HAS_CPP26_REFLECTION == 1), with compile-time source_location +
// consteval signature parsing + std::format + std::expected + std::stacktrace
// fallback for current /std:c++latest compilers (MSVC 19.44+, GCC, Clang).

#if __has_include("logforge.hpp")
#include "logforge.hpp"
#else
#include "../../cpp/include/logforge.hpp"
#endif

#include <concepts>
#include <format>
#include <source_location>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

#if defined(__cpp_impl_reflection) && __cpp_impl_reflection >= 202506L && __has_include(<meta>)
#include <meta>
#define LOGFORGE_HAS_CPP26_REFLECTION 1
#else
#define LOGFORGE_HAS_CPP26_REFLECTION 0
#endif

#if __has_include(<expected>)
#include <expected>
#endif
#if defined(__cpp_lib_expected) && __cpp_lib_expected >= 202202L
#define LOGFORGE_HAS_EXPECTED 1
#else
#define LOGFORGE_HAS_EXPECTED 0
#endif

#if __has_include(<stacktrace>)
#include <stacktrace>
#endif
#if defined(__cpp_lib_stacktrace) && __cpp_lib_stacktrace >= 202011L
#define LOGFORGE_HAS_STACKTRACE 1
#else
#define LOGFORGE_HAS_STACKTRACE 0
#endif

namespace logforge::v26 {

namespace reflect {

struct ParsedFunctionName {
    std::string_view qualified;
    std::string_view short_name;
};

constexpr std::string_view trim_view(std::string_view sv) noexcept {
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n')) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n')) {
        sv.remove_suffix(1);
    }
    return sv;
}

/// Compile-time parser turning std::source_location::function_name() into
/// clean qualified ("ns::Class::method") and short ("method") names.
constexpr ParsedFunctionName parse_function_signature(std::string_view raw) noexcept {
    raw = trim_view(raw);
    if (raw.empty()) return {raw, raw};

    // Strip trailing GCC/Clang "[with ...]" clause if present.
    if (raw.back() == ']') {
        if (auto pos = raw.rfind(" [with "); pos != std::string_view::npos) {
            raw = trim_view(raw.substr(0, pos));
        }
    }

    // Locate first top-level parameter '(' outside template arguments '<...>'.
    size_t angle_depth = 0;
    size_t paren_pos = std::string_view::npos;
    for (size_t i = 0; i < raw.size(); ++i) {
        char c = raw[i];
        if (c == '<') {
            ++angle_depth;
        } else if (c == '>' && angle_depth > 0) {
            --angle_depth;
        } else if (c == '(' && angle_depth == 0) {
            // Keep "operator()" together if followed immediately by ")".
            if (i >= 8 && raw.substr(i - 8, 8) == "operator" && i + 1 < raw.size() && raw[i + 1] == ')') {
                ++i;
                continue;
            }
            paren_pos = i;
            break;
        }
    }

    std::string_view head = (paren_pos != std::string_view::npos) ? trim_view(raw.substr(0, paren_pos)) : raw;

    // Strip trailing template arguments "<...>" attached to the function identifier.
    if (!head.empty() && head.back() == '>') {
        size_t depth = 0;
        size_t open_ang = std::string_view::npos;
        for (size_t i = head.size(); i-- > 0;) {
            if (head[i] == '>') {
                ++depth;
            } else if (head[i] == '<') {
                if (depth > 0) --depth;
                if (depth == 0) {
                    open_ang = i;
                    break;
                }
            }
        }
        if (open_ang != std::string_view::npos) {
            bool is_op = (open_ang >= 8 && head.substr(open_ang - 8, 8) == "operator");
            if (!is_op) {
                head = trim_view(head.substr(0, open_ang));
            }
        }
    }

    // Walk backward across qualified identifier chain respecting balanced '<...>'.
    size_t back_angle = 0;
    size_t qual_start = 0;
    for (size_t i = head.size(); i-- > 0;) {
        char c = head[i];
        if (c == '>') {
            ++back_angle;
        } else if (c == '<' && back_angle > 0) {
            --back_angle;
        } else if (back_angle == 0 && (c == ' ' || c == '\t' || c == '*' || c == '&')) {
            qual_start = i + 1;
            break;
        }
    }

    std::string_view qualified = trim_view(head.substr(qual_start));

    // Extract short function name after the final top-level "::".
    size_t short_start = 0;
    size_t s_angle = 0;
    for (size_t i = qualified.size(); i-- > 0;) {
        char c = qualified[i];
        if (c == '>') {
            ++s_angle;
        } else if (c == '<' && s_angle > 0) {
            --s_angle;
        } else if (s_angle == 0 && c == ':' && i > 0 && qualified[i - 1] == ':') {
            short_start = i + 1;
            break;
        }
    }

    std::string_view short_name = qualified.substr(short_start);
    return {qualified, short_name};
}

namespace detail {

template <typename T>
consteval std::string_view raw_type_probe() noexcept {
    return std::source_location::current().function_name();
}

template <auto V>
consteval std::string_view raw_value_probe() noexcept {
    return std::source_location::current().function_name();
}

constexpr std::string_view strip_tag_prefix(std::string_view s) noexcept {
    s = trim_view(s);
    if (s.rfind("struct ", 0) == 0) return trim_view(s.substr(7));
    if (s.rfind("class ", 0) == 0) return trim_view(s.substr(6));
    if (s.rfind("enum ", 0) == 0) return trim_view(s.substr(5));
    if (s.rfind("union ", 0) == 0) return trim_view(s.substr(6));
    return s;
}

constexpr std::string_view extract_probe_arg(std::string_view sig, std::string_view marker) noexcept {
    auto pos = sig.find(marker);
    if (pos == std::string_view::npos) return sig;
    pos += marker.size();
    size_t depth = 1;
    size_t end = pos;
    while (end < sig.size() && depth > 0) {
        if (sig[end] == '<') ++depth;
        else if (sig[end] == '>') {
            --depth;
            if (depth == 0) break;
        }
        ++end;
    }
    return strip_tag_prefix(sig.substr(pos, end - pos));
}

} // namespace detail

/// Compile-time reflected type name (zero RTTI / typeid overhead).
template <typename T>
consteval std::string_view type_name() noexcept {
#if LOGFORGE_HAS_CPP26_REFLECTION
    return std::meta::display_string_of(^^T);
#else
    return detail::extract_probe_arg(detail::raw_type_probe<T>(), "raw_type_probe<");
#endif
}

/// Compile-time reflected enumerator name for any compile-time enum constant (zero macros).
template <auto EnumVal>
    requires std::is_enum_v<decltype(EnumVal)>
consteval std::string_view enum_value_name() noexcept {
#if LOGFORGE_HAS_CPP26_REFLECTION
    return std::meta::identifier_of(^^EnumVal);
#else
    auto full = detail::extract_probe_arg(detail::raw_value_probe<EnumVal>(), "raw_value_probe<");
    if (auto sep = full.rfind("::"); sep != std::string_view::npos) {
        return trim_view(full.substr(sep + 2));
    }
    return full;
#endif
}

template <typename T>
struct StructReflector {
    static constexpr bool is_reflected = false;
};

template <typename E>
struct EnumReflector {
    static constexpr bool is_reflected = false;
};

template <typename E>
    requires std::is_enum_v<E>
constexpr std::string_view enum_to_string(E val) noexcept {
#if LOGFORGE_HAS_CPP26_REFLECTION
    template for (constexpr auto e : std::define_static_array(std::meta::enumerators_of(^^E))) {
        if (val == [:e:]) return std::meta::identifier_of(e);
    }
    return "Unknown";
#else
    if constexpr (EnumReflector<E>::is_reflected) {
        return EnumReflector<E>::to_string(val);
    } else {
        (void)val;
        return "";
    }
#endif
}

namespace detail {

template <typename Opt>
struct is_optional_t : std::false_type {};
template <typename U>
struct is_optional_t<std::optional<U>> : std::true_type {};

inline void append_reflected_value(std::string_view key, const Value& v, std::vector<Field>& out, std::string_view prefix) {
    std::string full_key;
    if (prefix.empty()) {
        full_key.assign(key);
    } else {
        full_key.reserve(prefix.size() + 1 + key.size());
        full_key.append(prefix);
        full_key.push_back('.');
        full_key.append(key);
    }
    out.emplace_back(std::move(full_key), v);
}

template <typename M>
inline void reflect_member(std::string_view name, const M& val, std::vector<Field>& out, std::string_view prefix);

template <typename T>
inline void reflect_struct_impl(const T& obj, std::vector<Field>& out, std::string_view prefix) {
#if LOGFORGE_HAS_CPP26_REFLECTION
    template for (constexpr auto m : std::define_static_array(
                      std::meta::nonstatic_data_members_of(^^T, std::meta::access_context::current()))) {
        reflect_member(std::meta::identifier_of(m), obj.[:m:], out, prefix);
    }
#else
    if constexpr (StructReflector<std::remove_cvref_t<T>>::is_reflected) {
        StructReflector<std::remove_cvref_t<T>>::visit(obj, [&](std::string_view fname, const auto& fval) {
            reflect_member(fname, fval, out, prefix);
        });
    } else {
        (void)obj;
        (void)out;
        (void)prefix;
    }
#endif
}

template <typename M>
inline void reflect_member(std::string_view name, const M& val, std::vector<Field>& out, std::string_view prefix) {
    using D = std::remove_cvref_t<M>;
    std::string sub_key;
    if (prefix.empty()) {
        sub_key.assign(name);
    } else {
        sub_key.reserve(prefix.size() + 1 + name.size());
        sub_key.append(prefix);
        sub_key.push_back('.');
        sub_key.append(name);
    }

    if constexpr (is_optional_t<D>::value) {
        if (val.has_value()) {
            reflect_member(name, *val, out, prefix);
        } else {
            out.emplace_back(std::move(sub_key), Value(std::monostate{}));
        }
    } else if constexpr (std::is_same_v<D, bool>) {
        out.emplace_back(std::move(sub_key), Value(val));
    } else if constexpr (std::is_enum_v<D>) {
        auto ename = enum_to_string(val);
        if (!ename.empty()) {
            out.emplace_back(std::move(sub_key), Value(std::string(ename)));
        } else {
            out.emplace_back(std::move(sub_key), Value(static_cast<int64_t>(val)));
        }
    } else if constexpr (std::is_integral_v<D>) {
        out.emplace_back(std::move(sub_key), Value(static_cast<int64_t>(val)));
    } else if constexpr (std::is_floating_point_v<D>) {
        out.emplace_back(std::move(sub_key), Value(static_cast<double>(val)));
    } else if constexpr (std::is_same_v<D, std::string> || std::is_same_v<D, std::string_view>) {
        out.emplace_back(std::move(sub_key), Value(std::string(val)));
    } else if constexpr (std::is_same_v<D, const char*>) {
        out.emplace_back(std::move(sub_key), val ? Value(std::string(val)) : Value(std::monostate{}));
    } else if constexpr (std::is_same_v<D, QuantityValue>) {
        out.emplace_back(std::move(sub_key), Value(val));
    } else if constexpr (LOGFORGE_HAS_CPP26_REFLECTION || StructReflector<D>::is_reflected) {
        reflect_struct_impl(val, out, sub_key);
    } else {
        (void)val;
    }
}

} // namespace detail

template <typename T>
inline void extract_struct_fields(const T& obj, std::vector<Field>& out, std::string_view prefix = "") {
    detail::reflect_struct_impl(obj, out, prefix);
}

} // namespace reflect

#if LOGFORGE_HAS_CPP26_REFLECTION
template <auto Fn, typename... Args>
decltype(auto) call_traced(Args&&... args) {
    constexpr auto fn_name = std::meta::identifier_of(^^Fn);
    if (!Log::is_enabled(LogLevel::Info)) {
        return Fn(std::forward<Args>(args)...);
    }
    auto st = Log::stage(std::string(fn_name), {{"FunctionName", std::string(fn_name)}});
    try {
        if constexpr (std::is_void_v<std::invoke_result_t<decltype(Fn), Args...>>) {
            Fn(std::forward<Args>(args)...);
            return;
        } else {
            return Fn(std::forward<Args>(args)...);
        }
    } catch (const std::exception& ex) {
        st.fail(ex.what());
        throw;
    } catch (...) {
        st.fail("unknown exception");
        throw;
    }
}
#endif

template <typename... Args>
struct FormatLoc {
    std::format_string<Args...> fmt;
    std::source_location loc;

    template <typename S>
        requires std::convertible_to<const S&, std::string_view>
    consteval FormatLoc(const S& s, std::source_location l = std::source_location::current())
        : fmt(s), loc(l) {}
};

class Log26 {
public:
    static inline constexpr bool has_native_reflection = (LOGFORGE_HAS_CPP26_REFLECTION != 0);

    static inline bool is_enabled(LogLevel lvl) noexcept {
        return Log::is_enabled(lvl);
    }

    static std::string capture_stacktrace([[maybe_unused]] size_t skip = 1, [[maybe_unused]] size_t max_frames = 32) {
#if LOGFORGE_HAS_STACKTRACE
        try {
            return std::to_string(std::stacktrace::current(skip, max_frames));
        } catch (...) {
            return {};
        }
#else
        return {};
#endif
    }

    template <typename... Args>
    static void log_fmt(LogLevel lvl, FormatLoc<std::type_identity_t<Args>...> fmt_loc, Args&&... args) {
        if (!Log::is_enabled(lvl)) return;
        std::string msg = std::format(fmt_loc.fmt, std::forward<Args>(args)...);
        auto parsed = reflect::parse_function_signature(fmt_loc.loc.function_name());
        std::vector<Field> fields;
        fields.reserve(5);
        fields.emplace_back("FunctionName", std::string(parsed.short_name));
        fields.emplace_back("QualifiedFunction", std::string(parsed.qualified));
        fields.emplace_back("SourceFile", std::string(fmt_loc.loc.file_name()));
        fields.emplace_back("SourceLine", static_cast<int64_t>(fmt_loc.loc.line()));
        fields.emplace_back("SourceColumn", static_cast<int64_t>(fmt_loc.loc.column()));
        Log::emit(lvl, msg, std::nullopt, std::nullopt, std::nullopt, std::nullopt, {}, std::move(fields));
    }

    template <typename... Args>
    static void trace(FormatLoc<std::type_identity_t<Args>...> fl, Args&&... args) {
        log_fmt(LogLevel::Trace, fl, std::forward<Args>(args)...);
    }

    template <typename... Args>
    static void debug(FormatLoc<std::type_identity_t<Args>...> fl, Args&&... args) {
        log_fmt(LogLevel::Debug, fl, std::forward<Args>(args)...);
    }

    template <typename... Args>
    static void info(FormatLoc<std::type_identity_t<Args>...> fl, Args&&... args) {
        log_fmt(LogLevel::Info, fl, std::forward<Args>(args)...);
    }

    template <typename... Args>
    static void success(FormatLoc<std::type_identity_t<Args>...> fl, Args&&... args) {
        if (!Log::is_enabled(LogLevel::Info)) return;
        std::string msg = std::format(fl.fmt, std::forward<Args>(args)...);
        auto parsed = reflect::parse_function_signature(fl.loc.function_name());
        std::vector<Field> fields;
        fields.reserve(6);
        fields.emplace_back("LogSubLevel", std::string("Success"));
        fields.emplace_back("FunctionName", std::string(parsed.short_name));
        fields.emplace_back("QualifiedFunction", std::string(parsed.qualified));
        fields.emplace_back("SourceFile", std::string(fl.loc.file_name()));
        fields.emplace_back("SourceLine", static_cast<int64_t>(fl.loc.line()));
        fields.emplace_back("SourceColumn", static_cast<int64_t>(fl.loc.column()));
        Log::emit(LogLevel::Info, msg, std::nullopt, std::nullopt, std::nullopt, std::nullopt, {}, std::move(fields));
    }

    template <typename... Args>
    static void warn(FormatLoc<std::type_identity_t<Args>...> fl, Args&&... args) {
        log_fmt(LogLevel::Warn, fl, std::forward<Args>(args)...);
    }

    template <typename... Args>
    static void error(FormatLoc<std::type_identity_t<Args>...> fl, Args&&... args) {
        log_fmt(LogLevel::Error, fl, std::forward<Args>(args)...);
    }

    template <typename... Args>
    static void fatal(FormatLoc<std::type_identity_t<Args>...> fl, Args&&... args) {
        log_fmt(LogLevel::Fatal, fl, std::forward<Args>(args)...);
    }

    template <typename T>
    static void log_struct(LogLevel lvl,
                           std::string_view msg,
                           const T& obj,
                           std::source_location loc = std::source_location::current()) {
        if (!Log::is_enabled(lvl)) return;
        auto parsed = reflect::parse_function_signature(loc.function_name());
        std::vector<Field> fields;
        fields.emplace_back("StructType", std::string(reflect::type_name<std::remove_cvref_t<T>>()));
        fields.emplace_back("FunctionName", std::string(parsed.short_name));
        fields.emplace_back("QualifiedFunction", std::string(parsed.qualified));
        fields.emplace_back("SourceFile", std::string(loc.file_name()));
        fields.emplace_back("SourceLine", static_cast<int64_t>(loc.line()));
        reflect::extract_struct_fields(obj, fields);
        Log::emit(lvl, std::string(msg), std::nullopt, std::nullopt, std::nullopt, std::nullopt, {}, std::move(fields));
    }

    template <typename T>
    static void debug_struct(std::string_view msg, const T& obj, std::source_location loc = std::source_location::current()) {
        log_struct(LogLevel::Debug, msg, obj, loc);
    }

    template <typename T>
    static void info_struct(std::string_view msg, const T& obj, std::source_location loc = std::source_location::current()) {
        log_struct(LogLevel::Info, msg, obj, loc);
    }

    template <typename T>
    static void warn_struct(std::string_view msg, const T& obj, std::source_location loc = std::source_location::current()) {
        log_struct(LogLevel::Warn, msg, obj, loc);
    }

    template <typename T>
    static void error_struct(std::string_view msg, const T& obj, std::source_location loc = std::source_location::current()) {
        log_struct(LogLevel::Error, msg, obj, loc);
    }

    [[nodiscard]] static StageGuard auto_stage(std::vector<Field> fields = {},
                                               std::source_location loc = std::source_location::current()) {
        if (!Log::is_enabled(LogLevel::Info)) return StageGuard();
        auto parsed = reflect::parse_function_signature(loc.function_name());
        fields.emplace_back("FunctionName", std::string(parsed.short_name));
        fields.emplace_back("QualifiedFunction", std::string(parsed.qualified));
        fields.emplace_back("SourceFile", std::string(loc.file_name()));
        fields.emplace_back("SourceLine", static_cast<int64_t>(loc.line()));
        return Log::stage(std::string(parsed.qualified), std::move(fields));
    }

    static void error_with_trace(std::string_view msg,
                                 std::vector<Field> fields = {},
                                 std::source_location loc = std::source_location::current()) {
        if (!Log::is_enabled(LogLevel::Error)) return;
        auto parsed = reflect::parse_function_signature(loc.function_name());
        auto st = capture_stacktrace(1, 32);
        fields.emplace_back("FunctionName", std::string(parsed.short_name));
        fields.emplace_back("QualifiedFunction", std::string(parsed.qualified));
        fields.emplace_back("SourceFile", std::string(loc.file_name()));
        fields.emplace_back("SourceLine", static_cast<int64_t>(loc.line()));
        if (!st.empty()) fields.emplace_back("Stacktrace", st);
        Log::emit(LogLevel::Error, std::string(msg), st.empty() ? std::nullopt : std::optional<std::string>(st),
                  std::nullopt, std::nullopt, std::nullopt, {}, std::move(fields));
    }

#if LOGFORGE_HAS_EXPECTED
    template <typename T, typename E>
    static std::expected<T, E> inspect_expected(std::expected<T, E> exp,
                                                std::string_view context,
                                                std::source_location loc = std::source_location::current()) {
        if (!exp.has_value() && Log::is_enabled(LogLevel::Error)) {
            auto parsed = reflect::parse_function_signature(loc.function_name());
            std::string err_str;
            if constexpr (std::formattable<E, char>) {
                err_str = std::format("{}", exp.error());
            } else {
                err_str = "unexpected error";
            }
            Log::emit(LogLevel::Error, std::string(context), err_str, std::nullopt, std::nullopt, std::nullopt, {},
                      {
                          {"FunctionName", std::string(parsed.short_name)},
                          {"QualifiedFunction", std::string(parsed.qualified)},
                          {"SourceFile", std::string(loc.file_name())},
                          {"SourceLine", static_cast<int64_t>(loc.line())}
                      });
        }
        return exp;
    }

    template <typename Fn>
    static auto catch_expected(Fn&& fn,
                               std::string_view context = "Operation failed",
                               std::source_location loc = std::source_location::current())
        -> std::expected<std::invoke_result_t<Fn>, std::string> {
        using R = std::invoke_result_t<Fn>;
        try {
            if constexpr (std::is_void_v<R>) {
                std::forward<Fn>(fn)();
                return {};
            } else {
                return std::forward<Fn>(fn)();
            }
        } catch (const std::exception& ex) {
            std::string err(ex.what());
            if (Log::is_enabled(LogLevel::Error)) {
                auto parsed = reflect::parse_function_signature(loc.function_name());
                auto st = capture_stacktrace(1, 24);
                std::vector<Field> fields{
                    {"FunctionName", std::string(parsed.short_name)},
                    {"QualifiedFunction", std::string(parsed.qualified)},
                    {"SourceFile", std::string(loc.file_name())},
                    {"SourceLine", static_cast<int64_t>(loc.line())}
                };
                if (!st.empty()) fields.emplace_back("Stacktrace", st);
                Log::emit(LogLevel::Error, std::string(context), err, std::nullopt, std::nullopt, std::nullopt, {}, std::move(fields));
            }
            return std::unexpected(std::move(err));
        } catch (...) {
            std::string err("unknown exception");
            if (Log::is_enabled(LogLevel::Error)) {
                auto parsed = reflect::parse_function_signature(loc.function_name());
                Log::emit(LogLevel::Error, std::string(context), err, std::nullopt, std::nullopt, std::nullopt, {},
                          {
                              {"FunctionName", std::string(parsed.short_name)},
                              {"QualifiedFunction", std::string(parsed.qualified)},
                              {"SourceFile", std::string(loc.file_name())},
                              {"SourceLine", static_cast<int64_t>(loc.line())}
                          });
            }
            return std::unexpected(std::move(err));
        }
    }
#endif
};

} // namespace logforge::v26

#if LOGFORGE_HAS_CPP26_REFLECTION
#define LOGFORGE26_FIELD(member)
#define LOGFORGE26_REFLECT_STRUCT(Type, ...)
#define LOGFORGE26_ENUMERATOR(value)
#define LOGFORGE26_REFLECT_ENUM(EnumType, ...)
#else
#define LOGFORGE26_FIELD(member) visitor(#member, obj.member);
#define LOGFORGE26_REFLECT_STRUCT(Type, ...)                                \
    template <>                                                             \
    struct ::logforge::v26::reflect::StructReflector<Type> {                \
        static constexpr bool is_reflected = true;                          \
        template <typename Fn>                                              \
        static void visit(const Type& obj, Fn&& visitor) {                  \
            __VA_ARGS__                                                     \
        }                                                                   \
    };

#define LOGFORGE26_ENUMERATOR(value)                                        \
    case EnumT::value: return #value;

#define LOGFORGE26_REFLECT_ENUM(EnumType, ...)                              \
    template <>                                                             \
    struct ::logforge::v26::reflect::EnumReflector<EnumType> {              \
        static constexpr bool is_reflected = true;                          \
        static constexpr std::string_view to_string(EnumType v) noexcept {  \
            using EnumT = EnumType;                                         \
            switch (v) {                                                    \
                __VA_ARGS__                                                 \
                default: return "Unknown";                                  \
            }                                                               \
        }                                                                   \
    };
#endif

#ifdef LOGFORGE_DISABLED
#define LOGFORGE26_TRACE(fmt, ...) ((void)0)
#define LOGFORGE26_DEBUG(fmt, ...) ((void)0)
#define LOGFORGE26_INFO(fmt, ...)  ((void)0)
#define LOGFORGE26_SUCCESS(fmt, ...) ((void)0)
#define LOGFORGE26_WARN(fmt, ...)  ((void)0)
#define LOGFORGE26_ERROR(fmt, ...) ((void)0)
#define LOGFORGE26_FATAL(fmt, ...) ((void)0)
#else
#define LOGFORGE26_TRACE(fmt, ...) \
    do { if (::logforge::v26::Log26::is_enabled(::logforge::LogLevel::Trace)) [[unlikely]] { \
        ::logforge::v26::Log26::trace((fmt), ##__VA_ARGS__); \
    } } while (0)
#define LOGFORGE26_DEBUG(fmt, ...) \
    do { if (::logforge::v26::Log26::is_enabled(::logforge::LogLevel::Debug)) [[unlikely]] { \
        ::logforge::v26::Log26::debug((fmt), ##__VA_ARGS__); \
    } } while (0)
#define LOGFORGE26_INFO(fmt, ...) \
    do { if (::logforge::v26::Log26::is_enabled(::logforge::LogLevel::Info)) [[unlikely]] { \
        ::logforge::v26::Log26::info((fmt), ##__VA_ARGS__); \
    } } while (0)
#define LOGFORGE26_SUCCESS(fmt, ...) \
    do { if (::logforge::v26::Log26::is_enabled(::logforge::LogLevel::Info)) [[unlikely]] { \
        ::logforge::v26::Log26::success((fmt), ##__VA_ARGS__); \
    } } while (0)
#define LOGFORGE26_WARN(fmt, ...) \
    do { if (::logforge::v26::Log26::is_enabled(::logforge::LogLevel::Warn)) [[unlikely]] { \
        ::logforge::v26::Log26::warn((fmt), ##__VA_ARGS__); \
    } } while (0)
#define LOGFORGE26_ERROR(fmt, ...) \
    do { if (::logforge::v26::Log26::is_enabled(::logforge::LogLevel::Error)) [[unlikely]] { \
        ::logforge::v26::Log26::error((fmt), ##__VA_ARGS__); \
    } } while (0)
#define LOGFORGE26_FATAL(fmt, ...) \
    do { if (::logforge::v26::Log26::is_enabled(::logforge::LogLevel::Fatal)) [[unlikely]] { \
        ::logforge::v26::Log26::fatal((fmt), ##__VA_ARGS__); \
    } } while (0)
#endif
