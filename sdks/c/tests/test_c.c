/* The C interface, used from C. Exits with 1 and names the line if something is wrong. */

#define _CRT_SECURE_NO_WARNINGS // Visual Studio warns about fopen
#include "logforge_c.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(what) \
    do { \
        if (!(what)) { \
            fprintf(stderr, "line %d: %s\n", __LINE__, #what); \
            exit(1); \
        } \
    } while (0)

static lf_string str(const char* text) {
    lf_string s;
    s.data = text;
    s.size = text ? strlen(text) : 0;
    return s;
}

static int is(lf_string s, const char* text) { return s.data && s.size == strlen(text) && memcmp(s.data, text, s.size) == 0; }

static lf_field text_field(const char* key, const char* text) {
    lf_field f;
    memset(&f, 0, sizeof(f));
    f.key = str(key);
    f.type = LF_TEXT;
    f.value.text = str(text);
    return f;
}

struct seen {
    int count;
    int dropped;
    char json[4096];
};

static void sink(void* user, const lf_record* record) {
    struct seen* seen = (struct seen*)user;
    lf_string json = lf_record_to_json(record);
    CHECK(json.data && json.size < sizeof(seen->json));
    memcpy(seen->json, json.data, json.size);
    seen->json[json.size] = 0;
    lf_free(json);
    ++seen->count;
}

static void drop(void* user) { ++((struct seen*)user)->dropped; }

static void patcher(void* user, const lf_record* record, lf_record_ref* ref) {
    lf_record changed = *record;
    (void)user;
    CHECK(is(record->message, "volt"));
    changed.stage = str("patched");
    lf_replace_record(ref, &changed);
}

int main(int argc, char** argv) {
    const char* path = argc > 1 ? argv[1] : "logforge_c_test.ndjson";
    struct seen seen;
    lf_config config;
    lf_event event;
    lf_field fields[3];
    lf_quantity volt;
    lf_field scope = text_field("Scope", "outer");
    char line[4096];
    FILE* file;
    uint64_t id;
    int lines = 0, count_before;

    memset(&seen, 0, sizeof(seen));
    CHECK(lf_abi_version() == LF_ABI_VERSION);
    CHECK(*lf_level_address() == LF_OFF);

    remove(path);
    lf_config_init(&config);
    CHECK(config.struct_size == sizeof(config) && config.redact_key_count == 10 && is(config.redact_keys[0], "password"));
    config.application = str("CTest");
    config.machine = str("BOX");
    config.file_path = str(path);
    CHECK(lf_configure(&config));
    CHECK(*lf_level_address() == LF_TRACE);

    id = lf_add_sink(sink, &seen, drop, LF_INFO, LF_SINK_ON_WRITER);
    CHECK(id != 0);
    CHECK(lf_add_patcher(patcher, NULL, NULL) != 0);

    memset(&volt, 0, sizeof(volt));
    volt.kind = str("si.voltage");
    volt.si_value = 3.31;
    volt.display_unit = str("V");
    fields[0] = text_field("token", "abc");
    fields[1] = text_field("Voltage", NULL);
    fields[1].type = LF_QUANTITY;
    fields[1].value.quantity = &volt;
    fields[2] = text_field("Count", NULL);
    fields[2].type = LF_INT;
    fields[2].value.i = -7;
    memset(&event, 0, sizeof(event));
    event.level = LF_INFO;
    event.message = str("volt");
    event.fields = fields;
    event.field_count = 3;
    lf_scope_push(&scope, 1);
    lf_log(&event);
    lf_scope_pop();
    lf_scope_pop(); /* one too many does no harm */
    CHECK(lf_flush(5000));
    CHECK(seen.count == 1);
    CHECK(strstr(seen.json, "\"logger\":\"CTest\",\"message\":\"volt\",\"machine\":\"BOX\",\"application\":\"CTest\""));
    CHECK(strstr(seen.json, "\"stage\":\"patched\",\"properties\":{\"Count\":-7,\"Scope\":\"outer\","
                            "\"Voltage\":{\"version\":1,\"kind\":\"si.voltage\",\"siValue\":3.31,\"displayUnit\":\"V\"},\"token\":\"[REDACTED]\"}"));

    event.level = LF_DEBUG; /* below the sink's level, but the file takes it */
    lf_log(&event);
    CHECK(lf_remove_sink(id) && !lf_remove_sink(id));
    CHECK(seen.count == 1 && seen.dropped == 1);
    lf_clear_patchers();

    { /* lists, maps, a packed block, and a finished record */
        static const char packed_text[] = "kPortNamebox";
        lf_field items[2], nested[2];
        lf_record record;
        char block[8 + 4 * 16 + 12];
        char* at = block;
        const int64_t count = 4;
        const struct { int32_t type, key; int64_t value; } entries[4] = {{LF_LIST, 1, 1}, {LF_BOOL, 0, 1}, {LF_INT, 4, 80}, {LF_TEXT, 4, 3}};
        memcpy(at, &count, 8);
        memcpy(at + 8, entries, sizeof(entries));
        memcpy(at + 8 + sizeof(entries), packed_text, 12);

        items[0] = text_field("password", "abc");
        items[1] = text_field("safe", "x");
        nested[0] = text_field("Map", NULL);
        nested[0].type = LF_MAP;
        nested[0].value.items.data = items;
        nested[0].value.items.size = 2;
        nested[1] = text_field("List", NULL);
        nested[1].type = LF_LIST;
        nested[1].value.items.data = nested;
        nested[1].value.items.size = 1;
        id = lf_add_sink(sink, &seen, NULL, LF_INFO, LF_SINK_ON_WRITER);
        event.level = LF_INFO;
        event.fields = nested;
        event.field_count = 2;
        event.thread_id = 77;
        lf_log(&event);
        CHECK(lf_flush(5000));
        CHECK(strstr(seen.json, "\"threadId\":77"));
        CHECK(strstr(seen.json, "\"properties\":{\"List\":[{\"password\":\"[REDACTED]\",\"safe\":\"x\"}],"
                                "\"Map\":{\"password\":\"[REDACTED]\",\"safe\":\"x\"}}"));

        memset(&fields[0], 0, sizeof(fields[0]));
        fields[0].type = LF_PACKED;
        fields[0].value.text.data = block;
        fields[0].value.text.size = sizeof(block);
        event.fields = fields;
        event.field_count = 1;
        lf_log(&event);
        CHECK(lf_flush(5000));
        CHECK(strstr(seen.json, "\"properties\":{\"Name\":\"box\",\"Port\":80,\"k\":[true]}"));
        count_before = seen.count;
        fields[0].value.text.size = 60; /* cut off: refused, not read past its end */
        lf_log(&event);

        memset(&record, 0, sizeof(record));
        record.level = LF_WARN;
        record.timestamp_utc = str("2026-01-02T03:04:05Z");
        record.message = str("finished");
        lf_write_record(&record);
        CHECK(lf_flush(5000));
        CHECK(seen.count == count_before); /* sinks don't get finished records */
        CHECK(lf_remove_sink(id));
        event.field_count = 0;
        event.level = LF_DEBUG;
    }

    lf_set_filter(str("warn"));
    CHECK(*lf_level_address() == LF_WARN);
    lf_log(&event);
    CHECK(lf_dropped_count() == 0);
    lf_shutdown();
    CHECK(*lf_level_address() == LF_OFF);

    file = fopen(path, "rb");
    CHECK(file);
    while (fgets(line, sizeof(line), file)) ++lines;
    fclose(file);
    CHECK(lines == 5);
    remove(path);
    CHECK(lf_crc32("123456789", 9) == 0xCBF43926u);
    puts("PASS: the C interface");
    return 0;
}
