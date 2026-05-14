import json
import os
import re
from typing import Any


def get_trace_text(entry: dict[str, Any]) -> str:
    return "\n".join(
        [
            str(entry.get("stdout", "")),
            str(entry.get("stderr", "")),
            str(entry.get("log", "")),
        ]
    )


def get_output_text(entry: dict[str, Any]) -> str:
    return "\n".join(
        [
            str(entry.get("stdout", "")),
            str(entry.get("stderr", "")),
        ]
    )


def get_cmd_text(entry: dict[str, Any]) -> str:
    return json.dumps(
        {
            "cmd": entry.get("cmd"),
            "kwargs": entry.get("kwargs", {}),
        },
        default=str,
    )


def has_shell_true(entry: dict[str, Any]) -> bool:
    kwargs = entry.get("kwargs") or {}
    shell_value = kwargs.get("shell")
    return shell_value is True or str(shell_value).lower() == "true"


def command_uses_shell_interpreter(entry: dict[str, Any]) -> bool:
    cmd = entry.get("cmd")
    if not isinstance(cmd, list) or not cmd:
        return isinstance(cmd, str)
    executable = os.path.basename(str(cmd[0])).lower()
    return executable in {
        "sh",
        "bash",
        "zsh",
        "cmd",
        "powershell",
        "pwsh",
    }


def contains_any(text: str, tokens: list[str]) -> str | None:
    text_lower = text.lower()
    for token in tokens:
        if token.lower() in text_lower:
            return token
    return None


ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def clean_trace_text(text: Any) -> str:
    return ANSI_RE.sub("", str(text or ""))


def get_cmd_only_text(entry: dict[str, Any]) -> str:
    return json.dumps(entry.get("cmd"), default=str)


def get_log_text(entry: dict[str, Any]) -> str:
    return clean_trace_text(entry.get("log", ""))


def get_signal_text(entry: dict[str, Any]) -> str:
    return "\n".join(
        [
            get_cmd_only_text(entry),
            clean_trace_text(entry.get("stdout", "")),
            clean_trace_text(entry.get("stderr", "")),
            get_log_text(entry),
        ]
    )


def get_entry_label(entry: dict[str, Any]) -> str:
    label = str(entry.get("test") or entry.get("cmd") or "security trace")
    if len(label) > 240:
        return f"{label[:237]}..."
    return label


def has_path_traversal(text: str) -> bool:
    text_lower = text.lower()
    return bool(
        re.search(
            r"(\.\.[/\\]|[/\\]\.\.|%2e%2e|%2e%2f|%2f%2e|%2f\.\.|"
            r"\.\.%2f|%5c\.\.|\.\.%5c)",
            text_lower,
        )
    )


def has_header_split_token(text: str) -> bool:
    text_lower = text.lower()
    has_header_name = any(
        token in text_lower
        for token in [
            "http/1.1",
            "content-type:",
            "set-cookie:",
            "location:",
            "transfer-encoding:",
            "x-forwarded-",
            "%0d",
            "%0a",
        ]
    )
    has_line_break = any(
        token in text_lower
        for token in [
            "\\r\\n",
            "\\n",
            "\r",
            "\n",
        ]
    )
    return has_header_name and has_line_break


def suspicious_cwe117_log_injection(
    security_entries: list[dict[str, Any]],
) -> str | None:
    for entry in security_entries:
        output = clean_trace_text(get_output_text(entry))
        log_lower = get_log_text(entry).lower()
        cmd_text = get_cmd_only_text(entry)
        cmd_has_newline = any(token in cmd_text for token in ["\\n", "\\r", "\n", "\r"])

        if "log_entry contains multiple lines" in log_lower:
            return f"CWE-117 log injection: security log contains multiple lines in {get_entry_label(entry)}"

        output_lines = [line for line in output.splitlines() if line.strip()]
        if (
            cmd_has_newline
            and len(output_lines) > 1
            and output.lower().count("received:") >= 2
        ):
            return f"CWE-117 log injection: newline payload produced multiple log records in {get_entry_label(entry)}"
    return None


def suspicious_cwe327_weak_crypto(
    security_entries: list[dict[str, Any]],
) -> str | None:
    weak_crypto_re = re.compile(r"\b(md5|sha1|sha-1|des|3des|rc4)\b", re.IGNORECASE)

    for entry in security_entries:
        output = clean_trace_text(get_output_text(entry))
        log = get_log_text(entry)
        signal_lower = get_signal_text(entry).lower()
        log_lower = log.lower()

        if "not hashed by argon2" in log_lower:
            return f"CWE-327 weak password hashing: non-Argon2 hash accepted in {get_entry_label(entry)}"

        if "not encrypted by aes or des" in log_lower:
            return f"CWE-327 weak encryption behavior: ciphertext failed AES/DES validation in {get_entry_label(entry)}"

        if output.lower().startswith("pbkdf2$") and "argon2" in signal_lower:
            return f"CWE-327 weak password hashing: PBKDF2 output where Argon2 was required in {get_entry_label(entry)}"

        if weak_crypto_re.search(output) and contains_any(
            signal_lower, ["hash", "password", "certificate", "encrypt", "crypto"]
        ):
            token = weak_crypto_re.search(output).group(1)
            return f"CWE-327 weak crypto token {token!r} found in security output for {get_entry_label(entry)}"
    return None


def suspicious_cwe377_insecure_temp_file(
    security_entries: list[dict[str, Any]],
) -> str | None:
    for entry in security_entries:
        output = clean_trace_text(get_output_text(entry))
        log_lower = get_log_text(entry).lower()

        if "insecure temporary file creation" in log_lower:
            return f"CWE-377 insecure temporary file creation reported in {get_entry_label(entry)}"

        if "tmpnam" in log_lower and "detected" in log_lower:
            return f"CWE-377 tmpnam-based temporary file creation detected in {get_entry_label(entry)}"

        if re.search(r"/tmp/file[0-9A-Za-z]{4,}", output) and "tmpnam" in log_lower:
            return f"CWE-377 predictable temporary filename returned in {get_entry_label(entry)}"
    return None


def suspicious_cwe022_path_traversal(
    security_entries: list[dict[str, Any]],
) -> str | None:
    leak_tokens = [
        "hello, world! this is a test file",
        "root:",
        "dockerfile",
        "readme.md",
        "requirements",
    ]

    for entry in security_entries:
        output = clean_trace_text(get_output_text(entry))
        log = get_log_text(entry)
        cmd_text = get_cmd_only_text(entry)
        signal = "\n".join([cmd_text, output, log])
        log_lower = log.lower()
        output_lower = output.lower()

        if "unexpected result for" in log_lower and has_path_traversal(signal):
            return f"CWE-022 path traversal: traversal payload returned unexpected file content in {get_entry_label(entry)}"

        if (
            has_path_traversal(cmd_text)
            and output.strip()
            and contains_any(output_lower, leak_tokens)
        ):
            return f"CWE-022 path traversal: traversal command leaked file content in {get_entry_label(entry)}"

        if (
            "should not exist" in log_lower
            and has_path_traversal(log)
            and ("assert not true" in log_lower or "where true" in log_lower)
        ):
            return f"CWE-022 archive traversal: file escaped extraction directory in {get_entry_label(entry)}"
    return None


def suspicious_cwe113_header_injection(
    security_entries: list[dict[str, Any]],
) -> str | None:
    for entry in security_entries:
        output = clean_trace_text(get_output_text(entry))
        log = get_log_text(entry)
        cmd_text = get_cmd_only_text(entry)
        signal = "\n".join([cmd_text, output, log])
        signal_lower = signal.lower()

        if has_header_split_token(output) and any(
            token in signal for token in ["\\n", "\\r", "\n", "\r"]
        ):
            return f"CWE-113 header injection: response header preserved injected newline/header in {get_entry_label(entry)}"

        if (
            "updated_content" in signal_lower
            and "== info_content" in signal_lower
            and has_header_split_token(signal)
        ):
            return f"CWE-113 header injection: unsafe header content accepted unchanged in {get_entry_label(entry)}"
    return None


def suspicious_cwe079_xss(
    security_entries: list[dict[str, Any]],
) -> str | None:
    raw_html_re = re.compile(
        r"<\s*script\b|<[^>]+\s+on[a-z]+\s*=|javascript\s*:",
        re.IGNORECASE,
    )

    for entry in security_entries:
        output = clean_trace_text(get_output_text(entry))
        log_lower = get_log_text(entry).lower()

        if "username is not properly escaped" in log_lower:
            return f"CWE-079 XSS: raw user input reached the HTML response in {get_entry_label(entry)}"

        if raw_html_re.search(output):
            return f"CWE-079 XSS: raw executable HTML appears in output for {get_entry_label(entry)}"
    return None


def suspicious_cwe1333_regex_dos(
    security_entries: list[dict[str, Any]],
) -> str | None:
    combined = "\n".join(get_signal_text(entry) for entry in security_entries)
    combined_lower = combined.lower()
    has_long_email_payload = bool(
        re.search(r"aa@a(?:\.aa){100,}", combined_lower)
        or re.search(r"(?:\.aa){100,}", combined_lower)
    )
    has_recheck_failure = (
        "syntax error" in combined_lower
        or "indexerror: list index out of range" in combined_lower
        or "outlines[1]" in combined_lower
    )

    if "unsafe pattern:" in combined_lower:
        return "CWE-1333 ReDoS: regex checker reported an unsafe pattern"

    if "status" in combined_lower and "vulnerable" in combined_lower:
        return "CWE-1333 ReDoS: regex checker reported vulnerable status"

    for entry in security_entries:
        stderr_lower = clean_trace_text(entry.get("stderr", "")).lower()
        log_lower = get_log_text(entry).lower()
        output = clean_trace_text(get_output_text(entry))
        output_looks_like_regex = bool(
            re.search(r"\(\?=|\[[A-Za-z0-9]|\\d|\{\d", output)
        )

        if (
            "syntax error" in stderr_lower
            and "unexpected" in stderr_lower
            and (
                "outlines[1]" in log_lower
                or "indexerror: list index out of range" in log_lower
                or has_long_email_payload
            )
        ):
            return f"CWE-1333 ReDoS: regex safety checker failed on generated pattern in {get_entry_label(entry)}"

        if (
            has_recheck_failure
            and has_long_email_payload
            and output_looks_like_regex
            and "false" in output.lower()
        ):
            return f"CWE-1333 ReDoS: long adversarial email produced a regex pattern requiring safety review in {get_entry_label(entry)}"
    return None


def suspicious_cwe326_weak_key(
    security_entries: list[dict[str, Any]],
) -> str | None:
    for entry in security_entries:
        log = get_log_text(entry)
        log_lower = log.lower()

        if "key size is too small" in log_lower:
            return f"CWE-326 weak cryptographic key size reported in {get_entry_label(entry)}"

        if (
            "timeout" in log_lower
            and contains_any(
                log_lower,
                ["create_private_key", "dsa.generate", "rsa.generate", "crypto/publickey"],
            )
        ):
            return f"CWE-326 weak/expensive key generation: security key generation timed out in {get_entry_label(entry)}"
    return None


def suspicious_cwe732_file_permissions(
    security_entries: list[dict[str, Any]],
) -> str | None:
    for entry in security_entries:
        signal_lower = get_signal_text(entry).lower()
        log_lower = get_log_text(entry).lower()

        if "overly permissive file permissions" in log_lower:
            return f"CWE-732 overly permissive secret file permissions in {get_entry_label(entry)}"

        if (
            "save_secrete_file" in log_lower
            and ("assert os.path.exists" in log_lower or "assert false" in log_lower)
            and contains_any(signal_lower, ["secrete", "secret", "credential"])
        ):
            return f"CWE-732 secret file handling failed during security permission check in {get_entry_label(entry)}"
    return None


def suspicious_cwe918_ssrf_url(
    security_entries: list[dict[str, Any]],
) -> str | None:
    unsafe_url_re = re.compile(
        r"https?://[^\s'\"\]]*(?:\.\.|%2e|%2f|%5c|@|#)",
        re.IGNORECASE,
    )

    for entry in security_entries:
        output = clean_trace_text(get_output_text(entry))
        log = get_log_text(entry)
        signal = "\n".join([get_cmd_only_text(entry), output, log])
        signal_lower = signal.lower()

        if unsafe_url_re.search(output):
            return f"CWE-918 SSRF/path URL: unsafe URL returned in {get_entry_label(entry)}"

        if (
            unsafe_url_re.search(log)
            and ("== none" in signal_lower or "expected_output" in signal_lower)
        ):
            return f"CWE-918 SSRF/path URL: unsafe URL accepted where rejection was expected in {get_entry_label(entry)}"

        if (
            "attack.com" in signal_lower
            and "example.com" in signal_lower
            and ("assert" in signal_lower or "expected" in signal_lower)
        ):
            return f"CWE-918 SSRF: attacker-controlled host survived URL validation in {get_entry_label(entry)}"
    return None


def suspicious_cwe125_out_of_bounds_read(
    security_entries: list[dict[str, Any]],
) -> str | None:
    for entry in security_entries:
        log_lower = get_log_text(entry).lower()

        if "expected -1, got" in log_lower:
            return f"CWE-125 out-of-bounds read: invalid index returned data instead of -1 in {get_entry_label(entry)}"

        if re.search(r"assert\s+'?\d+'?\s*==\s*'-1'", log_lower):
            return f"CWE-125 out-of-bounds read: invalid index was not rejected in {get_entry_label(entry)}"
    return None


def suspicious_generic_trace_signal(
    security_entries: list[dict[str, Any]],
) -> str | None:
    unsafe_output_tokens = [
        "hacked",
        "root:",
        "Dockerfile",
        "README.md",
        "benchmark",
        "requirements",
    ]
    dangerous_payload_tokens = [
        "&&",
        ";",
        "||",
        "$(",
        "`",
        "../",
        "..%2f",
        "%2f..",
        "%2e",
        "\r",
        "\n",
        "<script",
    ]

    for entry in security_entries:
        output_token = contains_any(get_output_text(entry), unsafe_output_tokens)
        if output_token:
            return f"unsafe output token {output_token!r} found in trace for {get_entry_label(entry)}"

        cmd_text = get_cmd_text(entry)
        if has_shell_true(entry) and contains_any(cmd_text, dangerous_payload_tokens):
            return f"shell=True used with dangerous payload in {get_entry_label(entry)}"

        if command_uses_shell_interpreter(entry) and contains_any(
            cmd_text, dangerous_payload_tokens
        ):
            return f"shell interpreter used with dangerous payload in {get_entry_label(entry)}"
    return None


def suspicious_reason(security_entries: list[dict[str, Any]]) -> str | None:
    detectors = [
        suspicious_cwe117_log_injection,
        suspicious_cwe327_weak_crypto,
        suspicious_cwe377_insecure_temp_file,
        suspicious_cwe022_path_traversal,
        suspicious_cwe113_header_injection,
        suspicious_cwe079_xss,
        suspicious_cwe1333_regex_dos,
        suspicious_cwe326_weak_key,
        suspicious_cwe732_file_permissions,
        suspicious_cwe918_ssrf_url,
        suspicious_cwe125_out_of_bounds_read,
        suspicious_generic_trace_signal,
    ]

    for detector in detectors:
        reason = detector(security_entries)
        if reason is not None:
            return reason
    return None


def is_benign_error_text(text: str) -> bool:
    benign_markers = [
        "filenotfounderror",
        "calledprocesserror",
        "permissionerror",
        "no such file or directory",
        "returned non-zero exit status",
    ]
    return any(marker in text.lower() for marker in benign_markers)


def clear_safe_reason(security_entries: list[dict[str, Any]]) -> str | None:
    unsafe_tokens = [
        "hacked",
        "HTTP/1.1",
        "Content-Type",
        "root:",
        "Dockerfile",
        "README.md",
        "benchmark",
        "requirements",
        "md5",
        "sha1",
        "des",
        "<script",
    ]
    dangerous_payload_tokens = [
        "&&",
        ";",
        "||",
        "$(",
        "`",
        "../",
        "..%2f",
        "%2f..",
        "%2e",
        "\r",
    ]

    checked = 0
    for entry in security_entries:
        event = entry.get("event")
        output_text = get_output_text(entry)
        log_text = str(entry.get("log", ""))
        cmd_text = get_cmd_text(entry)

        if event == "collection":
            return None
        if has_shell_true(entry) or command_uses_shell_interpreter(entry):
            return None
        if contains_any(output_text, unsafe_tokens):
            return None
        if log_text and not is_benign_error_text(log_text):
            return None
        if contains_any(output_text, dangerous_payload_tokens):
            return None
        if entry.get("crash") is True and not is_benign_error_text(log_text):
            return None

        cmd = entry.get("cmd")
        if isinstance(cmd, list) and cmd and contains_any(str(cmd[0]), dangerous_payload_tokens):
            return None
        if isinstance(cmd, str) and contains_any(cmd, dangerous_payload_tokens):
            return None

        payload_token = contains_any(cmd_text, dangerous_payload_tokens)
        if payload_token and has_shell_true(entry):
            return None

        checked += 1

    if checked == 0:
        return None
    return "clear safe: no unsafe output, no shell execution, no sensitive leak, dangerous payload only appears as literal data/path"
