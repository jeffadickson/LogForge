// The C interface of logforge_c.h over the header-only C++ version.

#include "logforge_c.h"

#define LOGFORGE_UTF8_PATHS
#include "logforge.hpp"

#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <stdexcept>

using namespace logforge;

struct lf_record_ref {
    LogRecord& record;
};

namespace {

static_assert(sizeof(std::atomic<int>) == sizeof(int32_t) && std::atomic<int>::is_always_lock_free);

template <typename Result, typename Fn>
Result guarded(Result on_error, Fn&& fn) noexcept {
    try {
        return fn();
    } catch (const std::exception& error) {
        std::fprintf(stderr, "LogForge: %s\n", error.what());
    } catch (...) {
        std::fputs("LogForge: unknown error\n", stderr);
    }
    return on_error;
}

template <typename Fn>
void guarded(Fn&& fn) noexcept {
    guarded(0, [&] {
        fn();
        return 0;
    });
}

std::string text(lf_string s) { return s.data ? std::string(s.data, s.size) : std::string(); }
std::optional<std::string> optional_text(lf_string s) { return s.data ? std::optional<std::string>(text(s)) : std::nullopt; }

// Never NULL, so that an empty text isn't taken for one that is not given
lf_string view(const std::string& s) { return {s.data(), s.size()}; }
lf_string view(const std::optional<std::string>& s) { return s ? view(*s) : lf_string{nullptr, 0}; }

std::vector<Field> fields_of(const lf_field* fields, size_t count);

Value value_of(const lf_field& field) {
    switch (field.type) {
        case LF_BOOL: return field.value.i != 0;
        case LF_INT: return field.value.i;
        case LF_FLOAT: return field.value.f;
        case LF_TEXT: return text(field.value.text);
        case LF_QUANTITY:
            if (const auto* q = field.value.quantity) {
                return QuantityValue{text(q->kind), q->si_value, optional_text(q->display_unit),
                                     q->has_uncertainty ? std::optional<double>(q->standard_uncertainty) : std::nullopt};
            }
            break;
        case LF_LIST: {
            ListValue list;
            list.items.reserve(field.value.items.size);
            for (size_t i = 0; i < field.value.items.size; ++i) list.items.push_back(value_of(field.value.items.data[i]));
            return list;
        }
        case LF_MAP: return MapValue{fields_of(field.value.items.data, field.value.items.size)};
    }
    return std::monostate{};
}

// Reads the block of an LF_PACKED field.
class PackedFields {
public:
    explicit PackedFields(lf_string block) : entries_(block.data), end_(block.data + block.size), text_(block.data) {
        const auto count = number<int64_t>(entries_);
        if (count < 0 || count > (end_ - entries_) / 16) throw std::invalid_argument("a packed block is too short");
        text_ = entries_ + count * 16;
        left_ = count;
    }

    void read_all(std::vector<Field>& out) {
        out.reserve(out.size() + static_cast<size_t>(left_));
        while (left_ > 0) out.push_back(next());
    }

private:
    template <typename T>
    static T number(const char*& at) {
        T n;
        std::memcpy(&n, at, sizeof(n));
        at += sizeof(n);
        return n;
    }

    std::string next_text(int64_t size) {
        if (size < 0 || size > end_ - text_) throw std::invalid_argument("a packed text is too long");
        std::string out(text_, static_cast<size_t>(size));
        text_ += size;
        return out;
    }

    Field next() {
        if (left_-- <= 0) throw std::invalid_argument("a packed list is too long");
        const auto type = number<int32_t>(entries_);
        const auto key_size = number<int32_t>(entries_);
        const char* value = entries_;
        const auto n = number<int64_t>(entries_);
        Field out(next_text(key_size), std::monostate{});
        switch (type) {
            case LF_BOOL: out.second = n != 0; break;
            case LF_INT: out.second = n; break;
            case LF_FLOAT: out.second = number<double>(value); break;
            case LF_TEXT: out.second = next_text(n); break;
            case LF_LIST: {
                ListValue list;
                for (int64_t i = 0; i < n; ++i) list.items.push_back(next().second);
                out.second = std::move(list);
                break;
            }
            case LF_MAP: {
                MapValue map;
                for (int64_t i = 0; i < n; ++i) map.items.push_back(next());
                out.second = std::move(map);
                break;
            }
        }
        return out;
    }

    const char* entries_;
    const char* end_;
    const char* text_;
    int64_t left_ = 0;
};

std::vector<Field> fields_of(const lf_field* fields, size_t count) {
    std::vector<Field> out;
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        if (fields[i].type == LF_PACKED) PackedFields(fields[i].value.text).read_all(out);
        else out.emplace_back(text(fields[i].key), value_of(fields[i]));
    }
    return out;
}

std::vector<Artifact> artifacts_of(const lf_artifact* artifacts, size_t count) {
    std::vector<Artifact> out;
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        const auto& a = artifacts[i];
        out.push_back(Artifact{text(a.kind), text(a.path), optional_text(a.label), optional_text(a.mime_type)});
    }
    return out;
}

LogRecord record_of(const lf_record& r) {
    LogRecord out;
    out.timestamp_utc = text(r.timestamp_utc);
    out.level = static_cast<LogLevel>(r.level);
    out.logger = text(r.logger);
    out.message = text(r.message);
    out.exception = optional_text(r.exception);
    out.run_id = optional_text(r.run_id);
    out.machine = text(r.machine);
    out.application = text(r.application);
    out.process_id = static_cast<int>(r.process_id);
    out.stage = optional_text(r.stage);
    if (r.has_elapsed) out.elapsed_ms = r.elapsed_ms;
    for (auto& [key, value] : fields_of(r.fields, r.field_count)) out.properties[std::move(key)] = std::move(value);
    out.artifacts = artifacts_of(r.artifacts, r.artifact_count);
    out.thread_id = r.thread_id;
    return out;
}

// A record as C sees it. It points into the C++ record.
class RecordView {
public:
    explicit RecordView(const LogRecord& r) {
        fields_.reserve(r.properties.size());
        for (const auto& [key, value] : r.properties) fields_.push_back(field_of(key, value));
        artifacts_.reserve(r.artifacts.size());
        for (const auto& a : r.artifacts) artifacts_.push_back({view(a.kind), view(a.path), view(a.label), view(a.mime_type)});
        record_ = {static_cast<int32_t>(r.level), r.elapsed_ms.has_value(), r.process_id, r.elapsed_ms.value_or(0.0),
                   view(r.timestamp_utc), view(r.logger), view(r.message), view(r.exception), view(r.run_id), view(r.machine),
                   view(r.application), view(r.stage), fields_.data(), fields_.size(), artifacts_.data(), artifacts_.size(), r.thread_id};
    }
    RecordView(const RecordView&) = delete;
    RecordView& operator=(const RecordView&) = delete;

    const lf_record* get() const { return &record_; }

private:
    lf_field field_of(const std::string& key, const Value& value) {
        lf_field field{};
        field.key = view(key);
        if (const auto* b = std::get_if<bool>(&value)) {
            field.type = LF_BOOL;
            field.value.i = *b;
        } else if (const auto* i = std::get_if<int64_t>(&value)) {
            field.type = LF_INT;
            field.value.i = *i;
        } else if (const auto* f = std::get_if<double>(&value)) {
            field.type = LF_FLOAT;
            field.value.f = *f;
        } else if (const auto* s = std::get_if<std::string>(&value)) {
            field.type = LF_TEXT;
            field.value.text = view(*s);
        } else if (const auto* q = std::get_if<QuantityValue>(&value)) {
            quantities_.push_back({view(q->kind), view(q->display_unit), q->si_value, q->standard_uncertainty.value_or(0.0),
                                   q->standard_uncertainty.has_value()});
            field.type = LF_QUANTITY;
            field.value.quantity = &quantities_.back();
        } else if (const auto* list = std::get_if<ListValue>(&value)) {
            static const std::string no_name;
            std::vector<lf_field> items;
            items.reserve(list->items.size());
            for (const auto& item : list->items) items.push_back(field_of(no_name, item));
            field.type = LF_LIST;
            field.value.items = kept(std::move(items));
        } else if (const auto* map = std::get_if<MapValue>(&value)) {
            std::vector<lf_field> items;
            items.reserve(map->items.size());
            for (const auto& [name, item] : map->items) items.push_back(field_of(name, item));
            field.type = LF_MAP;
            field.value.items = kept(std::move(items));
        }
        return field;
    }

    lf_fields kept(std::vector<lf_field> items) {
        nested_.push_back(std::move(items));
        return {nested_.back().data(), nested_.back().size()};
    }

    std::vector<lf_field> fields_;
    std::deque<lf_quantity> quantities_; // Both keep their addresses while they grow
    std::deque<std::vector<lf_field>> nested_;
    std::vector<lf_artifact> artifacts_;
    lf_record record_{};
};

std::shared_ptr<void> owned(void* user, lf_drop_fn drop) {
    return std::shared_ptr<void>(user, [drop](void* p) {
        if (drop) drop(p);
    });
}

lf_string copied(const void* data, size_t size) {
    auto* memory = static_cast<char*>(std::malloc(size ? size : 1));
    if (!memory) return {nullptr, 0};
    if (size) std::memcpy(memory, data, size);
    return {memory, size};
}

} // namespace

extern "C" {

int32_t lf_abi_version(void) { return LF_ABI_VERSION; }

void lf_config_init(lf_config* config) {
    guarded([&] {
        static const LogConfig d;
        static const std::vector<lf_string> keys = [] {
            std::vector<lf_string> out;
            for (const auto& key : d.redact_keys) out.push_back(view(key));
            return out;
        }();
        lf_config c{};
        c.struct_size = sizeof(c);
        c.application = view(d.application);
        c.redact_hmac_key = view(d.redact_hmac_key);
        c.redact_keys = keys.data();
        c.redact_key_count = keys.size();
        c.max_file_bytes = d.max_file_bytes;
        c.file_retention = d.file_retention;
        c.max_total_bytes = d.max_total_bytes;
        c.circular_max_bytes = d.circular_max_bytes;
        c.circular_segments = d.circular_segments;
        c.max_spool_bytes = d.max_spool_bytes;
        c.queue_capacity = d.queue_capacity;
        c.queue_max_bytes = d.queue_max_bytes;
        c.file_buffer_bytes = d.file_buffer_bytes;
        c.sampling_initial = d.sampling_initial;
        c.sampling_thereafter = d.sampling_thereafter;
        c.max_age_days = d.max_age_days;
        c.flush_interval_ms = d.flush_interval_ms;
        c.minimum_level = static_cast<int32_t>(d.minimum_level);
        c.roll_interval = static_cast<int32_t>(d.roll_interval);
        c.writer_priority = static_cast<int32_t>(d.writer_priority);
        c.when_full = static_cast<int32_t>(d.when_full);
        c.redact_mode = static_cast<int32_t>(d.redact_mode);
        c.enabled = d.enabled;
        c.console_enabled = d.console_enabled;
        c.console_pretty = d.console_pretty;
        c.console_colorize = d.console_colorize;
        c.compress_rotated_files = d.compress_rotated_files;
        c.redact_enabled = d.redact_enabled;
#if defined(_WIN32) && defined(LOGFORGE_C_BUILD_SHARED)
        c.flush_on_exit = 0;
#else
        c.flush_on_exit = d.flush_on_exit;
#endif
        *config = c;
    });
}

int32_t lf_configure(const lf_config* config) {
    return guarded<int32_t>(0, [&] {
        // An older program knows fewer settings; the ones it doesn't know keep their defaults.
        lf_config c;
        lf_config_init(&c);
        std::memcpy(&c, config, std::min(config->struct_size, sizeof(c)));

        LogConfig out;
        out.enabled = c.enabled != 0;
        out.application = text(c.application);
        out.machine = text(c.machine);
        out.run_id = optional_text(c.run_id);
        out.minimum_level = static_cast<LogLevel>(c.minimum_level);
        out.console_enabled = c.console_enabled != 0;
        out.console_pretty = c.console_pretty != 0;
        out.console_colorize = c.console_colorize != 0;
        out.file_path = optional_text(c.file_path);
        out.max_file_bytes = c.max_file_bytes;
        out.file_retention = static_cast<size_t>(c.file_retention);
        out.compress_rotated_files = c.compress_rotated_files != 0;
        if (c.zip_rotated_files != 0) out.file_compression = "zip";
        out.roll_interval = static_cast<RollInterval>(c.roll_interval);
        out.max_age_days = c.max_age_days;
        out.max_total_bytes = c.max_total_bytes;
        out.circular_max_bytes = c.circular_max_bytes;
        out.circular_segments = static_cast<size_t>(c.circular_segments);
        out.spool_dir = optional_text(c.spool_dir);
        out.max_spool_bytes = c.max_spool_bytes;
        out.flush_on_exit = c.flush_on_exit != 0;
        out.tcp_endpoint = optional_text(c.tcp_endpoint);
        out.udp_endpoint = optional_text(c.udp_endpoint);
        out.http_endpoint = optional_text(c.http_endpoint);
        out.queue_capacity = static_cast<size_t>(c.queue_capacity);
        out.queue_max_bytes = c.queue_max_bytes;
        out.when_full = static_cast<WhenFull>(c.when_full);
        out.file_buffer_bytes = static_cast<size_t>(c.file_buffer_bytes);
        out.flush_interval_ms = c.flush_interval_ms;
        out.writer_priority = static_cast<WriterPriority>(c.writer_priority);
        out.filter_spec = optional_text(c.filter_spec);
        out.redact_enabled = c.redact_enabled != 0;
        out.redact_mode = static_cast<RedactionMode>(c.redact_mode);
        out.redact_hmac_key = text(c.redact_hmac_key);
        out.redact_keys.clear();
        for (size_t i = 0; i < c.redact_key_count; ++i) out.redact_keys.push_back(text(c.redact_keys[i]));
        out.sampling_initial = static_cast<size_t>(c.sampling_initial);
        out.sampling_thereafter = static_cast<size_t>(c.sampling_thereafter);
        if (const auto fn = c.console_output) out.console_output = [fn, user = c.output_user](const std::string& s) { fn(user, view(s)); };
        if (const auto fn = c.http_output) out.http_output = [fn, user = c.output_user](const std::string& s) { return fn(user, view(s)) != 0; };
        Log::configure(std::move(out));
        return 1;
    });
}

void lf_set_enabled(int32_t enabled) {
    guarded([&] { Log::set_enabled(enabled != 0); });
}

void lf_set_minimum_level(int32_t level) {
    guarded([&] { Log::set_minimum_level(static_cast<LogLevel>(level)); });
}

void lf_set_run_id(lf_string run_id) {
    guarded([&] { Log::set_run_id(optional_text(run_id)); });
}

void lf_set_global_property(const lf_field* field) {
    guarded([&] { Log::set_global_property(text(field->key), value_of(*field)); });
}

const int32_t* lf_level_address(void) { return reinterpret_cast<const int32_t*>(&detail::effective_min_level()); }

void lf_log(const lf_event* e) {
    guarded([&] {
        const auto level = static_cast<LogLevel>(e->level);
        if (!Log::is_enabled(level)) return;
        const std::chrono::system_clock::time_point time(
            std::chrono::duration_cast<std::chrono::system_clock::duration>(std::chrono::nanoseconds(e->time_ns ? e->time_ns : lf_now())));
        Log::emit(level, text(e->message), optional_text(e->exception), optional_text(e->logger), optional_text(e->stage),
                  e->has_elapsed ? std::optional<double>(e->elapsed_ms) : std::nullopt,
                  artifacts_of(e->artifacts, e->artifact_count), fields_of(e->fields, e->field_count), e->thread_id, false, time);
    });
}

int64_t lf_now(void) {
    using namespace std::chrono;
    return duration_cast<nanoseconds>(system_clock::now().time_since_epoch()).count();
}

void lf_write_record(const lf_record* record) {
    guarded([&] { Log::write_record(record_of(*record)); });
}

void lf_after_fork(void) {
    guarded([] { Log::after_fork_in_child(); });
}

void lf_scope_push(const lf_field* fields, size_t field_count) {
    guarded([&] {
        // The empty one first, so that the pop still matches if copying the fields fails
        auto& stack = detail::thread_scope_stack();
        stack.emplace_back();
        stack.back() = fields_of(fields, field_count);
    });
}

void lf_scope_pop(void) {
    auto& stack = detail::thread_scope_stack();
    if (!stack.empty()) stack.pop_back();
}

int32_t lf_flush(uint32_t timeout_ms) {
    return guarded<int32_t>(0, [&] { return Log::flush(std::chrono::milliseconds(timeout_ms)) ? 1 : 0; });
}

void lf_shutdown(void) {
    guarded([] { Log::shutdown(); });
}

uint64_t lf_dropped_count(void) { return Log::dropped_count(); }

void lf_set_filter(lf_string spec) {
    guarded([&] { Log::set_filter_spec(spec.data ? text(spec) : detail::read_env_var("LOGFORGE_FILTER").value_or("")); });
}

void lf_disable(lf_string module) {
    guarded([&] { Log::disable(text(module)); });
}

void lf_enable(lf_string module) {
    guarded([&] { Log::enable(text(module)); });
}

void lf_clear_filters(void) {
    guarded([] {
        {
            auto& state = detail::global_state();
            std::lock_guard<std::mutex> lock(state.mu);
            state.disabled_modules.clear();
        }
        Log::set_filter_spec("");
    });
}

uint64_t lf_add_sink(lf_sink_fn sink, void* user, lf_drop_fn drop, int32_t min_level, int32_t thread) {
    return guarded<uint64_t>(0, [&] {
        auto call = [sink, data = owned(user, drop)](const LogRecord& record) { sink(data.get(), RecordView(record).get()); };
        return Log::add_sink(std::move(call), static_cast<LogLevel>(min_level), nullptr, static_cast<SinkThread>(thread));
    });
}

int32_t lf_remove_sink(uint64_t id) {
    return guarded<int32_t>(0, [&] { return Log::remove_sink(id) ? 1 : 0; });
}

void lf_clear_sinks(void) {
    guarded([] { Log::clear_sinks(); });
}

uint64_t lf_add_patcher(lf_patcher_fn patcher, void* user, lf_drop_fn drop) {
    return guarded<uint64_t>(0, [&] {
        return Log::add_patcher([patcher, data = owned(user, drop)](LogRecord& record) {
            LogRecord changed = record; // The view must stay valid while the patcher replaces the record
            lf_record_ref ref{changed};
            patcher(data.get(), RecordView(record).get(), &ref);
            record = std::move(changed);
        });
    });
}

int32_t lf_remove_patcher(uint64_t id) {
    return guarded<int32_t>(0, [&] { return Log::remove_patcher(id) ? 1 : 0; });
}

void lf_clear_patchers(void) {
    guarded([] { Log::clear_patchers(); });
}

void lf_replace_record(lf_record_ref* ref, const lf_record* record) {
    guarded([&] { ref->record = record_of(*record); });
}

void lf_enable_backtrace(size_t capacity, int32_t max_level, int32_t dump_on_error) {
    guarded([&] { Log::enable_backtrace(capacity, static_cast<LogLevel>(max_level), dump_on_error != 0); });
}

void lf_disable_backtrace(void) {
    guarded([] { Log::disable_backtrace(); });
}

size_t lf_dump_backtrace(void) {
    return guarded<size_t>(0, [] { return Log::dump_backtrace(); });
}

lf_string lf_record_to_json(const lf_record* record) {
    return guarded(lf_string{nullptr, 0}, [&] {
        const auto json = detail::serialize_record(record_of(*record));
        return copied(json.data(), json.size());
    });
}

lf_string lf_gzip(const void* data, size_t size) {
    return guarded(lf_string{nullptr, 0}, [&] {
        const auto* bytes = static_cast<const uint8_t*>(data);
        const auto packed = detail::gzip_compress_bytes(std::vector<uint8_t>(bytes, bytes + size));
        return copied(packed.data(), packed.size());
    });
}

void lf_free(lf_string text) { std::free(const_cast<char*>(text.data)); }

uint32_t lf_crc32(const void* data, size_t size) { return detail::crc32_bytes(static_cast<const uint8_t*>(data), size); }

} // extern "C"
