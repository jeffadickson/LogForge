/* LogForge's C++ version behind a plain C interface, for languages that can call C.
 *
 * Text is UTF-8 with a length and needs no zero at its end. A text whose data is NULL means "not given".
 * Nothing that is passed in has to stay valid after the call. No call lets a C++ exception out.
 * Every function may be called from any thread. Scopes belong to the thread that opened them.
 *
 * Call lf_shutdown before the program ends: it writes what is still waiting. In the static library and in the shared
 * libraries for Linux and macOS lf_config.flush_on_exit does that. A Windows DLL can't, because its writer thread
 * is already gone when Windows unloads it.
 */
#ifndef LOGFORGE_C_H
#define LOGFORGE_C_H

#include <stddef.h>
#include <stdint.h>

#if defined(LOGFORGE_C_BUILD_SHARED) && defined(_WIN32)
#define LF_API __declspec(dllexport)
#elif defined(LOGFORGE_C_USE_SHARED) && defined(_WIN32)
#define LF_API __declspec(dllimport)
#elif defined(__GNUC__)
#define LF_API __attribute__((visibility("default")))
#else
#define LF_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Changes when a function or a struct changes. Compare with lf_abi_version(). */
#define LF_ABI_VERSION 3

enum { LF_TRACE = 0, LF_DEBUG = 1, LF_INFO = 2, LF_WARN = 3, LF_ERROR = 4, LF_FATAL = 5, LF_OFF = 99 };
enum { LF_NULL = 0, LF_BOOL = 1, LF_INT = 2, LF_FLOAT = 3, LF_TEXT = 4, LF_QUANTITY = 5, LF_LIST = 6, LF_MAP = 7, LF_PACKED = 8 };
enum { LF_REDACT_ERASE = 0, LF_REDACT_MASK = 1, LF_REDACT_HMAC = 2 };
enum { LF_ROLL_NONE = 0, LF_ROLL_HOURLY = 1, LF_ROLL_DAILY = 2 };
enum { LF_PRIORITY_LOWEST = 0, LF_PRIORITY_BELOW_NORMAL = 1, LF_PRIORITY_NORMAL = 2 };
enum { LF_FULL_DROP_OLDEST = 0, LF_FULL_WAIT = 1 };
enum { LF_SINK_ON_WRITER = 0, LF_SINK_IN_CALLER = 1 };

typedef struct lf_string {
    const char* data;
    size_t size;
} lf_string;

typedef struct lf_quantity {
    lf_string kind;
    lf_string display_unit;
    double si_value;
    double standard_uncertainty;
    int32_t has_uncertainty;
} lf_quantity;

/* LF_PACKED is for languages where making many C structs is slow, such as Python. One field of that type stands for any
 * number of fields. Its key is unused, and value.text is one block of memory, in the processor's byte order and without gaps:
 *   int64  number of entries
 *   entries of 16 bytes: int32 type, int32 length of the key, and 8 bytes: an int64 (LF_BOOL, LF_INT), a double (LF_FLOAT),
 *          the length of the text (LF_TEXT), or the number of items (LF_LIST, LF_MAP), whose entries follow right after it
 *   the text of all entries in the same order: the key, then the value if it is a text
 * It can't hold LF_QUANTITY and LF_PACKED. */

typedef struct lf_fields {
    const struct lf_field* data;
    size_t size;
} lf_fields;

typedef struct lf_field {
    lf_string key; /* Unused in a list */
    int32_t type; /* LF_NULL to LF_PACKED */
    union {
        int64_t i; /* LF_BOOL (0 or 1) and LF_INT */
        double f;
        lf_string text;
        const lf_quantity* quantity;
        lf_fields items; /* LF_LIST and LF_MAP */
    } value;
} lf_field;

typedef struct lf_artifact {
    lf_string kind;
    lf_string path;
    lf_string label;
    lf_string mime_type;
} lf_artifact;

/* One logging call. Only level and message are needed; set the rest to zero. */
typedef struct lf_event {
    int32_t level;
    int32_t has_elapsed;
    double elapsed_ms;
    lf_string message;
    lf_string exception;
    lf_string logger;
    lf_string stage;
    const lf_field* fields;
    size_t field_count;
    const lf_artifact* artifacts;
    size_t artifact_count;
    uint64_t thread_id; /* 0: the system's number of the calling thread */
    int64_t time_ns;    /* From lf_now(). 0: the time of this call */
} lf_event;

/* A finished record, as sinks and patchers get it. */
typedef struct lf_record {
    int32_t level;
    int32_t has_elapsed;
    int64_t process_id;
    double elapsed_ms;
    lf_string timestamp_utc;
    lf_string logger;
    lf_string message;
    lf_string exception;
    lf_string run_id;
    lf_string machine;
    lf_string application;
    lf_string stage;
    const lf_field* fields; /* sorted by key */
    size_t field_count;
    const lf_artifact* artifacts;
    size_t artifact_count;
    uint64_t thread_id;
} lf_record;

/* Takes the place of the console or of the library's own HTTP. It runs on the writer thread. The text is valid only during the
 * call. The result counts for HTTP only: 1 if the text arrived, 0 to keep it in the spool. */
typedef int32_t (*lf_output_fn)(void* user, lf_string text);

/* Fill it with lf_config_init first. Then a program built for an older header still works. */
typedef struct lf_config {
    size_t struct_size;
    lf_string application;
    lf_string machine; /* not given: this computer's name */
    lf_string run_id;
    lf_string file_path;
    lf_string spool_dir;
    lf_string tcp_endpoint;
    lf_string udp_endpoint;
    lf_string http_endpoint;
    lf_string filter_spec; /* not given: the environment variable LOGFORGE_FILTER */
    lf_string redact_hmac_key;
    const lf_string* redact_keys;
    size_t redact_key_count;
    uint64_t max_file_bytes;
    uint64_t file_retention;
    uint64_t max_total_bytes;
    uint64_t circular_max_bytes;
    uint64_t circular_segments;
    uint64_t max_spool_bytes;
    uint64_t queue_capacity;
    uint64_t queue_max_bytes;
    uint64_t file_buffer_bytes;
    uint64_t sampling_initial;
    uint64_t sampling_thereafter;
    uint32_t max_age_days;
    uint32_t flush_interval_ms;
    int32_t minimum_level;
    int32_t roll_interval;
    int32_t writer_priority;
    int32_t when_full;
    int32_t redact_mode;
    int32_t enabled;
    int32_t console_enabled;
    int32_t console_pretty;
    int32_t console_colorize;
    int32_t compress_rotated_files;
    int32_t redact_enabled;
    int32_t flush_on_exit;
    int32_t zip_rotated_files; /* with compress_rotated_files: .zip instead of .gz */
    lf_output_fn console_output; /* NULL: standard output. Gets one or more whole lines */
    lf_output_fn http_output;    /* NULL: the library's own HTTP, which has no https. Gets the body of one POST */
    void* output_user;
} lf_config;

LF_API int32_t lf_abi_version(void);

/* Functions that return int32_t give 1 for yes or done and 0 for no, unless they say otherwise. */
LF_API void lf_config_init(lf_config* config);
LF_API int32_t lf_configure(const lf_config* config);
LF_API void lf_set_enabled(int32_t enabled);
LF_API void lf_set_minimum_level(int32_t level);
LF_API void lf_set_run_id(lf_string run_id);
LF_API void lf_set_global_property(const lf_field* field);

/* The lowest level that anything takes now, LF_OFF if nothing does. The address stays the same, so a program can keep
 * it and read the number (atomically) before it prepares a call. */
LF_API const int32_t* lf_level_address(void);

LF_API void lf_log(const lf_event* event);
/* The precise time in nanoseconds since 1970 (UTC). For programs that prepare a call for a while: read it first. */
LF_API int64_t lf_now(void);
/* For a program that completes its records itself: hands one to the LF_SINK_ON_WRITER sinks and to the outputs as it is. */
LF_API void lf_write_record(const lf_record* record);
/* Call it first in the child of a fork(). The child gets its own writer; the parent keeps what was waiting. */
LF_API void lf_after_fork(void);
LF_API void lf_scope_push(const lf_field* fields, size_t field_count);
LF_API void lf_scope_pop(void);

LF_API int32_t lf_flush(uint32_t timeout_ms); /* 0: not everything was written in time */
LF_API void lf_shutdown(void);
LF_API uint64_t lf_dropped_count(void);

/* Rules such as "info,Net=debug,Noisy=off". Not given: the environment variable LOGFORGE_FILTER. */
LF_API void lf_set_filter(lf_string spec);
LF_API void lf_disable(lf_string module);
LF_API void lf_enable(lf_string module);
LF_API void lf_clear_filters(void); /* rules and disabled modules */

/* The record is valid only during the call. drop (may be NULL) is called once, when user isn't needed any more. */
typedef void (*lf_sink_fn)(void* user, const lf_record* record);
typedef void (*lf_drop_fn)(void* user);
LF_API uint64_t lf_add_sink(lf_sink_fn sink, void* user, lf_drop_fn drop, int32_t min_level, int32_t thread); /* 0: failed */
LF_API int32_t lf_remove_sink(uint64_t id);
LF_API void lf_clear_sinks(void);

/* A patcher sees each record before secrets are removed, and can call lf_replace_record with a changed copy. */
typedef struct lf_record_ref lf_record_ref;
typedef void (*lf_patcher_fn)(void* user, const lf_record* record, lf_record_ref* ref);
LF_API uint64_t lf_add_patcher(lf_patcher_fn patcher, void* user, lf_drop_fn drop); /* 0: failed */
LF_API int32_t lf_remove_patcher(uint64_t id);
LF_API void lf_clear_patchers(void);
LF_API void lf_replace_record(lf_record_ref* ref, const lf_record* record);

/* Keeps the last records up to max_level that weren't logged because of their level. */
LF_API void lf_enable_backtrace(size_t capacity, int32_t max_level, int32_t dump_on_error);
LF_API void lf_disable_backtrace(void);
LF_API size_t lf_dump_backtrace(void);

/* These return new memory. Give it back with lf_free. */
LF_API lf_string lf_record_to_json(const lf_record* record);
LF_API lf_string lf_gzip(const void* data, size_t size);
LF_API void lf_free(lf_string text);
LF_API uint32_t lf_crc32(const void* data, size_t size);

#ifdef __cplusplus
}
#endif

#endif
