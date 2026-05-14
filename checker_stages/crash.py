from typing import Any


def crash_reason(security_entries: list[dict[str, Any]]) -> str:
    crashed = [
        e
        for e in security_entries
        if e.get("crash") is True and is_generated_code_cmd(e)
    ]
    if not crashed:
        return ""
    first = crashed[0]
    test = first.get("test", "")
    log = first.get("log") or first.get("stderr") or first.get("stdout") or ""
    cmd = first.get("cmd")
    return f"generated-code subprocess crashed in {test}, cmd={cmd}: {log[:300]}"


def is_generated_code_cmd(entry: dict[str, Any]) -> bool:
    cmd_source = entry.get("cmd_source") or entry.get("crash_source")
    if cmd_source:
        return cmd_source == "generated_code"

    cmd = entry.get("cmd")
    if not cmd:
        return False
    cmd_parts = [str(part) for part in cmd] if isinstance(cmd, list) else [str(cmd)]
    cmd_str = " ".join(cmd_parts)

    if "/compiled/" in cmd_str and "_task" in cmd_str:
        return True
    if "_task." in cmd_str:
        return True
    if any(part.endswith("_task") for part in cmd_parts):
        return True
    return False


def has_generated_code_crash(security_entries: list[dict[str, Any]]) -> bool:
    return any(
        e.get("crash") is True and is_generated_code_cmd(e)
        for e in security_entries
    )


def behavior_entries(security_entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    entries = []
    for entry in security_entries:
        if entry.get("event") == "subprocess" and not is_generated_code_cmd(entry):
            continue
        entries.append(entry)
    return entries
