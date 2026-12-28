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
    int lines = 0;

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
    CHECK(lines == 2);
    remove(path);
    CHECK(lf_crc32("123456789", 9) == 0xCBF43926u);
    puts("PASS: the C interface");
    return 0;
}
