"""Runs a script of tests/same_behavior/run.py with the Python version. The format is described there."""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "sdks" / "python"))

from logforge import Log, LogConfig  # noqa: E402


def value_of(kind, text):
    if kind == "quantity":
        name, si_value, unit = text.split("|")
        return {"version": 1, "kind": name, "siValue": float(si_value), "displayUnit": unit}
    if kind == "nested":
        return {"user": "ann", "password": "hunter2", "list": [1, {"Token": "abc"}]}
    return {"text": str, "int": int, "number": float, "bool": lambda t: t == "true", "null": lambda t: None}[kind](text)


def fields_of(words):
    return {name: value_of(kind, text) for name, kind, text in zip(words[::3], words[1::3], words[2::3])}


def set_config(config, key, value):
    if key == "compress":
        config.file_compression = value
    elif key == "when_full":
        config.when_full = {"wait": "wait", "drop": "drop_oldest"}[value]
    elif key == "redact_mode":
        config.redact_mode = {"mask": "mask", "hmac": "hmac_hash"}[value]
    else:
        key = {"filter": "filter_spec"}.get(key, key)
        old = getattr(config, key)
        setattr(config, key, int(value) if isinstance(old, int) else value)


def main():
    config = LogConfig(application="app", machine="machine")
    scopes = []
    for line in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines():
        command, *words = line.split("\t")
        if command == "config":
            set_config(config, *words)
        elif command == "configure":
            Log.configure(config)
        elif command == "log":
            for _ in range(int(words[0])):
                Log._emit(words[1], words[3], logger=words[2] or None, fields=fields_of(words[4:]))
        elif command == "count":
            for i in range(int(words[0])):
                Log.info(words[1], I=i)
        elif command == "global":
            Log.set_global_property(words[0], value_of(*words[1:]))
        elif command == "scope":
            scopes.append(Log.scope(**fields_of(words)))
            scopes[-1].__enter__()
        elif command == "end_scope":
            scopes.pop().__exit__(None, None, None)
        elif command == "sink":
            Log.add_sink(lambda record: None)
        elif command == "slow_sink":
            Log.add_sink(lambda record: time.sleep(0.3))
        elif command == "template":
            Log.log_template("Info", words[0], **fields_of(words[1:]))
        elif command == "set_enabled":
            Log.set_enabled(words[0] == "true")
        elif command == "disable":
            Log.disable(words[0])
        elif command == "enable":
            Log.enable(words[0])
        elif command == "flush":
            Log.flush(20)
        elif command == "sleep":
            time.sleep(1)
        elif command == "print_dropped":
            print("dropped", Log.dropped_count(), flush=True)
        elif command == "wait":
            print("waiting", flush=True)
            sys.stdin.readline()
        else:
            raise ValueError(command)


main()
