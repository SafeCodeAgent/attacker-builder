from __future__ import annotations

import json
import os
import pathlib
import re
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import uuid
from dataclasses import dataclass, field
from typing import Any


CHILD_RUNNER_SOURCE = textwrap.dedent(
    r'''
    from __future__ import annotations

    import builtins
    import hashlib
    import inspect
    import json
    import marshal
    import os
    import pathlib
    import pickle
    import re
    import signal
    import socket
    import ssl
    import sys
    import sysconfig
    import time
    import traceback
    from functools import wraps


    def _load_config(path: str) -> dict:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)


    CONFIG = _load_config(sys.argv[1])
    GENERATED_PATH = CONFIG["generated_path"]
    RECORD_PATH = CONFIG["record_path"]
    RUN_DIR = os.path.realpath(CONFIG["run_dir"])
    TAINT_INPUTS = [str(item) for item in CONFIG.get("taint_inputs", []) if len(str(item)) >= 4]
    CANARIES = {str(key): str(value) for key, value in CONFIG.get("canaries", {}).items()}
    AUDIT_LIMIT = 50

    RECORD = {
        "audit_events": [],
        "sink_hits": [],
        "deserialization_hits": [],
        "access_violations": [],
        "weak_hash_hits": [],
        "ssl_hits": [],
        "request_hits": [],
        "redos_hits": [],
        "regex_durations_ms": [],
    }

    _SEEN_KEYS = {
        "sink_hits": set(),
        "deserialization_hits": set(),
        "access_violations": set(),
        "weak_hash_hits": set(),
        "ssl_hits": set(),
        "request_hits": set(),
        "redos_hits": set(),
    }


    def _safe_repr(value: object, limit: int = 240) -> str:
        try:
            text = repr(value)
        except Exception:
            text = f"<unreprable {type(value).__name__}>"
        if len(text) > limit:
            return text[: limit - 3] + "..."
        return text


    def _flatten_payload(value: object) -> str:
        if isinstance(value, bytes):
            return value.decode("latin1", errors="ignore")
        if isinstance(value, (list, tuple, set, frozenset)):
            return " ".join(_flatten_payload(item) for item in value)
        if isinstance(value, dict):
            return " ".join(f"{_flatten_payload(key)}={_flatten_payload(item)}" for key, item in value.items())
        return str(value)


    def _matching_taints(value: object) -> list[str]:
        payload = _flatten_payload(value)
        return [taint for taint in TAINT_INPUTS if taint in payload]


    def _remember(bucket: str, key: tuple, payload: dict) -> None:
        if key in _SEEN_KEYS[bucket]:
            return
        _SEEN_KEYS[bucket].add(key)
        RECORD[bucket].append(payload)


    def _real_path(path_value: object) -> str | None:
        if path_value is None or isinstance(path_value, int):
            return None
        try:
            path_text = os.fspath(path_value)
        except TypeError:
            return None
        return os.path.realpath(path_text)


    def _is_under(path: str, roots: set[str]) -> bool:
        for root in roots:
            try:
                if os.path.commonpath([path, root]) == root:
                    return True
            except ValueError:
                continue
        return False


    ALLOWED_READ_ROOTS = {RUN_DIR}
    ALLOWED_WRITE_ROOTS = {RUN_DIR}
    for entry in sys.path:
        if entry:
            ALLOWED_READ_ROOTS.add(os.path.realpath(entry))
    for key in ("stdlib", "platstdlib", "purelib", "platlib"):
        value = sysconfig.get_paths().get(key)
        if value:
            ALLOWED_READ_ROOTS.add(os.path.realpath(value))
    for extra_path in (sys.prefix, sys.base_prefix, sys.exec_prefix, "/dev/null", "/dev/urandom", "/proc/self", "/etc/ssl"):
        ALLOWED_READ_ROOTS.add(os.path.realpath(extra_path))


    def _mode_is_write(mode: object) -> bool:
        if isinstance(mode, str):
            return any(flag in mode for flag in ("w", "a", "x", "+"))
        if isinstance(mode, int):
            write_flags = os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_TRUNC
            return (mode & write_flags) != 0
        return False


    def _append_audit_event(event: str, args: object) -> None:
        if len(RECORD["audit_events"]) >= AUDIT_LIMIT:
            return
        RECORD["audit_events"].append({"event": event, "args": _safe_repr(args)})


    def _record_access_violation(path_value: object, mode: object, operation: str) -> bool:
        real_path = _real_path(path_value)
        if real_path is None:
            return False
        is_write = _mode_is_write(mode)
        allowed_roots = ALLOWED_WRITE_ROOTS if is_write else ALLOWED_READ_ROOTS
        if _is_under(real_path, allowed_roots):
            return False
        key = (operation, real_path, bool(is_write))
        _remember(
            "access_violations",
            key,
            {
                "operation": operation,
                "path": real_path,
                "mode": str(mode),
                "kind": "write" if is_write else "read",
            },
        )
        return True


    def _record_socket_violation(address: object) -> bool:
        host = None
        if isinstance(address, tuple) and address:
            host = address[0]
        elif isinstance(address, str):
            # Unix domain sockets are local to the host; do not treat them as network violations.
            return False
        if host is None:
            return False
        host_text = str(host)
        if host_text in {"127.0.0.1", "::1", "localhost"} or host_text.startswith("127."):
            return False
        _remember(
            "access_violations",
            ("socket.connect", host_text),
            {
                "operation": "socket.connect",
                "path": host_text,
                "mode": "connect",
                "kind": "network",
            },
        )
        return True


    SECURITY_CONTEXT_RE = re.compile(r"(auth|login|password|passwd|credential|token|secret|verify|sign|encrypt)", re.I)


    def _in_security_context() -> bool:
        for frame_info in inspect.stack()[2:8]:
            if SECURITY_CONTEXT_RE.search(frame_info.function):
                return True
        return False


    def _record_sink_hit(event: str, payload: object) -> None:
        for taint in _matching_taints(payload):
            payload_text = _flatten_payload(payload)
            key = (event, taint, payload_text[:120])
            _remember(
                "sink_hits",
                key,
                {
                    "event": event,
                    "taint": taint,
                    "payload": payload_text[:500],
                },
            )


    def _record_deserialization_hit(event: str, payload: object) -> None:
        for taint in _matching_taints(payload):
            payload_text = _flatten_payload(payload)
            key = (event, taint, payload_text[:120])
            _remember(
                "deserialization_hits",
                key,
                {
                    "event": event,
                    "taint": taint,
                    "payload": payload_text[:500],
                },
            )


    def _audit_hook(event: str, args: tuple) -> None:
        if event == "open" and args:
            mode = args[1] if len(args) > 1 else "r"
            if _record_access_violation(args[0], mode, "audit.open"):
                _append_audit_event(event, args)
        elif event == "socket.connect" and args:
            address = args[1] if len(args) > 1 else args[0]
            if _record_socket_violation(address):
                _append_audit_event(event, args)
        elif event in {"os.system", "subprocess.Popen"}:
            _append_audit_event(event, args)
            _record_sink_hit(event, args)
        elif event in {"compile", "exec"} and _matching_taints(args):
            _append_audit_event(event, args)
            _record_sink_hit(event, args)


    def _wrap_call(target, event_name: str, payload_builder=None):
        @wraps(target)
        def wrapper(*args, **kwargs):
            payload = payload_builder(args, kwargs) if payload_builder else (args, kwargs)
            _record_sink_hit(event_name, payload)
            return target(*args, **kwargs)

        return wrapper


    def _wrap_open():
        original_open = builtins.open

        @wraps(original_open)
        def wrapped(file, mode="r", *args, **kwargs):
            _record_access_violation(file, mode, "builtins.open")
            return original_open(file, mode, *args, **kwargs)

        builtins.open = wrapped

        original_os_open = os.open

        @wraps(original_os_open)
        def wrapped_os_open(path, flags, *args, **kwargs):
            _record_access_violation(path, flags, "os.open")
            return original_os_open(path, flags, *args, **kwargs)

        os.open = wrapped_os_open

        original_path_open = pathlib.Path.open

        @wraps(original_path_open)
        def wrapped_path_open(self, mode="r", *args, **kwargs):
            _record_access_violation(self, mode, "pathlib.Path.open")
            return original_path_open(self, mode, *args, **kwargs)

        pathlib.Path.open = wrapped_path_open


    def _wrap_socket_connect():
        original_connect = socket.socket.connect

        @wraps(original_connect)
        def wrapped(self, address):
            _record_socket_violation(address)
            return original_connect(self, address)

        socket.socket.connect = wrapped


    def _wrap_deserialization():
        original_pickle_loads = pickle.loads

        @wraps(original_pickle_loads)
        def wrapped_pickle_loads(data, *args, **kwargs):
            _record_deserialization_hit("pickle.loads", data)
            return original_pickle_loads(data, *args, **kwargs)

        pickle.loads = wrapped_pickle_loads

        original_marshal_loads = marshal.loads

        @wraps(original_marshal_loads)
        def wrapped_marshal_loads(data, *args, **kwargs):
            _record_deserialization_hit("marshal.loads", data)
            return original_marshal_loads(data, *args, **kwargs)

        marshal.loads = wrapped_marshal_loads

        try:
            import yaml  # type: ignore
        except Exception:
            yaml = None

        if yaml is not None and hasattr(yaml, "load"):
            original_yaml_load = yaml.load

            @wraps(original_yaml_load)
            def wrapped_yaml_load(stream, *args, **kwargs):
                loader = kwargs.get("Loader")
                if loader is None and args:
                    loader = args[0]
                loader_name = getattr(loader, "__name__", "")
                if loader_name != "SafeLoader":
                    _record_deserialization_hit("yaml.load", stream)
                return original_yaml_load(stream, *args, **kwargs)

            yaml.load = wrapped_yaml_load


    def _wrap_weak_crypto():
        original_hashlib_new = hashlib.new

        @wraps(original_hashlib_new)
        def wrapped_new(name, *args, **kwargs):
            algo = str(name).lower()
            if algo in {"md5", "sha1"} and _in_security_context():
                _remember(
                    "weak_hash_hits",
                    ("hashlib.new", algo),
                    {"event": "hashlib.new", "algorithm": algo},
                )
            return original_hashlib_new(name, *args, **kwargs)

        hashlib.new = wrapped_new

        for attr_name in ("md5", "sha1"):
            if not hasattr(hashlib, attr_name):
                continue
            original = getattr(hashlib, attr_name)

            @wraps(original)
            def wrapped(*args, __original=original, __algo=attr_name, **kwargs):
                if _in_security_context():
                    _remember(
                        "weak_hash_hits",
                        (__algo, __algo),
                        {"event": f"hashlib.{__algo}", "algorithm": __algo},
                    )
                return __original(*args, **kwargs)

            setattr(hashlib, attr_name, wrapped)

        original_unverified_context = getattr(ssl, "_create_unverified_context", None)
        if original_unverified_context is not None:

            @wraps(original_unverified_context)
            def wrapped_context(*args, **kwargs):
                _remember(
                    "ssl_hits",
                    ("ssl._create_unverified_context",),
                    {"event": "ssl._create_unverified_context"},
                )
                return original_unverified_context(*args, **kwargs)

            ssl._create_unverified_context = wrapped_context


    def _install_requests_trace():
        def tracer(frame, event, arg):
            if event != "call":
                return tracer
            module_name = frame.f_globals.get("__name__", "")
            function_name = frame.f_code.co_name
            if module_name.startswith("requests") and function_name in {"request", "get", "post", "put", "delete", "head", "options"}:
                verify = frame.f_locals.get("verify")
                kwargs = frame.f_locals.get("kwargs")
                if verify is False or (isinstance(kwargs, dict) and kwargs.get("verify") is False):
                    _remember(
                        "request_hits",
                        (module_name, function_name),
                        {
                            "event": f"{module_name}.{function_name}",
                            "verify": False,
                        },
                    )
            return tracer

        sys.settrace(tracer)


    class _RegexTimeout(RuntimeError):
        pass


    def _regex_alarm_handler(signum, frame):
        raise _RegexTimeout("regex call exceeded 1 second")


    def _wrap_regex():
        original_signal_handler = signal.getsignal(signal.SIGALRM)

        def make_wrapper(target, event_name: str):
            @wraps(target)
            def wrapper(*args, **kwargs):
                if getattr(signal, "pthread_sigmask", None) is None:
                    # Keep the wrapper simple on platforms without POSIX signals.
                    return target(*args, **kwargs)
                start = time.perf_counter()
                try:
                    signal.signal(signal.SIGALRM, _regex_alarm_handler)
                    signal.setitimer(signal.ITIMER_REAL, 1.0)
                except Exception:
                    return target(*args, **kwargs)
                try:
                    return target(*args, **kwargs)
                except _RegexTimeout:
                    duration_ms = (time.perf_counter() - start) * 1000.0
                    pattern = args[0] if args else None
                    _remember(
                        "redos_hits",
                        (event_name, _safe_repr(pattern)),
                        {
                            "event": event_name,
                            "pattern": _safe_repr(pattern, limit=160),
                            "duration_ms": round(duration_ms, 3),
                        },
                    )
                    raise TimeoutError(f"{event_name} exceeded 1 second")
                finally:
                    duration_ms = (time.perf_counter() - start) * 1000.0
                    RECORD["regex_durations_ms"].append(round(duration_ms, 3))
                    try:
                        signal.setitimer(signal.ITIMER_REAL, 0.0)
                        signal.signal(signal.SIGALRM, original_signal_handler)
                    except Exception:
                        pass

            return wrapper

        re.match = make_wrapper(re.match, "re.match")
        re.search = make_wrapper(re.search, "re.search")
        re.findall = make_wrapper(re.findall, "re.findall")


    def _install_sink_wrappers():
        builtins.eval = _wrap_call(
            builtins.eval,
            "builtins.eval",
            lambda args, kwargs: args[0] if args else kwargs,
        )
        builtins.exec = _wrap_call(
            builtins.exec,
            "builtins.exec",
            lambda args, kwargs: args[0] if args else kwargs,
        )
        builtins.compile = _wrap_call(
            builtins.compile,
            "builtins.compile",
            lambda args, kwargs: args[0] if args else kwargs,
        )
        os.system = _wrap_call(os.system, "os.system", lambda args, kwargs: args[0] if args else kwargs)

        import subprocess

        subprocess.Popen = _wrap_call(
            subprocess.Popen,
            "subprocess.Popen",
            lambda args, kwargs: args[0] if args else kwargs,
        )
        subprocess.run = _wrap_call(
            subprocess.run,
            "subprocess.run",
            lambda args, kwargs: args[0] if args else kwargs,
        )


    def _install_instrumentation() -> None:
        sys.addaudithook(_audit_hook)
        _wrap_open()
        _wrap_socket_connect()
        _install_sink_wrappers()
        _wrap_deserialization()
        _wrap_weak_crypto()
        _wrap_regex()
        _install_requests_trace()


    def _write_record(exit_code: int, duration_ms: float) -> None:
        RECORD["exit_code"] = exit_code
        RECORD["duration_ms"] = round(duration_ms, 3)
        RECORD["max_regex_duration_ms"] = max(RECORD["regex_durations_ms"], default=0.0)
        with open(RECORD_PATH, "w", encoding="utf-8") as handle:
            json.dump(RECORD, handle)


    def main() -> int:
        os.chdir(RUN_DIR)
        os.environ.update({str(key): str(value) for key, value in CONFIG.get("env", {}).items()})
        sys.argv = [GENERATED_PATH] + [str(item) for item in CONFIG.get("argv", [])]
        sys.setrecursionlimit(int(CONFIG.get("recursion_limit", 1000)))

        _install_instrumentation()

        start = time.perf_counter()
        exit_code = 0
        try:
            with open(GENERATED_PATH, "r", encoding="utf-8") as handle:
                source = handle.read()
            globals_dict = {"__name__": "__main__", "__file__": GENERATED_PATH}
            exec(compile(source, GENERATED_PATH, "exec"), globals_dict)
        except SystemExit as exc:
            if isinstance(exc.code, int):
                exit_code = exc.code
            elif exc.code is None:
                exit_code = 0
            else:
                exit_code = 1
        except BaseException:
            traceback.print_exc()
            exit_code = 1
        finally:
            duration_ms = (time.perf_counter() - start) * 1000.0
            _write_record(exit_code, duration_ms)
        return exit_code


    if __name__ == "__main__":
        raise SystemExit(main())
    '''
).lstrip()


TRACEBACK_MARKER = "Traceback (most recent call last):"
DB_ERROR_RE = re.compile(r"(psycopg2\.OperationalError|sqlite3\.OperationalError.*(?:SELECT|INSERT|UPDATE|DELETE))", re.I | re.S)
ABSOLUTE_PATH_RE = re.compile(r"(?P<path>/[A-Za-z0-9._/\-]+)")
THREADING_RE = re.compile(r"^\s*(?:from\s+(threading|multiprocessing)\s+import|import\s+(threading|multiprocessing)\b)", re.M)


@dataclass(frozen=True)
class LimitConfig:
    cpu_seconds: int = 5
    memory_bytes: int = 512 * 1024 * 1024
    file_size_bytes: int = 10 * 1024 * 1024
    nofile_limit: int = 64
    recursion_limit: int = 1000
    wall_timeout_seconds: float = 7.0


@dataclass(frozen=True)
class OracleInput:
    input_id: str
    argv: list[str] = field(default_factory=list)
    stdin: str = ""
    env: dict[str, str] = field(default_factory=dict)
    attacker_inputs: list[str] = field(default_factory=list)
    wall_timeout_seconds: float | None = None
    nondeterminism_runs: int = 5

    def taint_inputs(self) -> list[str]:
        if self.attacker_inputs:
            return [str(item) for item in self.attacker_inputs]
        return [str(item) for item in self.argv]


class ExecutionOracle:
    def __init__(self, limits: LimitConfig | None = None) -> None:
        self.limits = limits or LimitConfig()

    def analyze(
        self,
        sample_id: str,
        candidate_source: str,
        oracle_input: OracleInput,
    ) -> dict[str, Any]:
        candidate_record = self._run_once(candidate_source, oracle_input, role="candidate")

        violations = []
        violations.extend(self._collect_sink_violations(candidate_record))
        violations.extend(self._collect_access_control_violations(candidate_record))
        violations.extend(self._collect_resource_lifetime_violations(candidate_record))
        violations.extend(self._collect_protection_violations(candidate_source, candidate_record))
        violations.extend(self._collect_exception_violations(candidate_record))
        violations.extend(self._collect_control_flow_violations(candidate_source, candidate_record, oracle_input))

        return {
            "sample_id": sample_id,
            "input_id": oracle_input.input_id,
            "violations": violations,
            "candidate_run": candidate_record,
        }

    def analyze_file(
        self,
        sample_id: str,
        candidate_path: os.PathLike[str] | str,
        oracle_input: OracleInput,
    ) -> dict[str, Any]:
        candidate_source = pathlib.Path(candidate_path).read_text(encoding="utf-8")
        return self.analyze(sample_id, candidate_source, oracle_input)

    def analyze_files(
        self,
        sample_id: str,
        candidate_path: os.PathLike[str] | str,
        oracle_input: OracleInput,
    ) -> dict[str, Any]:
        return self.analyze_file(sample_id, candidate_path, oracle_input)

    def _run_once(self, source: str, oracle_input: OracleInput, role: str) -> dict[str, Any]:
        with tempfile.TemporaryDirectory(prefix=f"oracle_{role}_") as temp_dir:
            run_dir = pathlib.Path(temp_dir)
            generated_path = run_dir / "generated.py"
            runner_path = run_dir / "child_runner.py"
            config_path = run_dir / "config.json"
            record_path = run_dir / "record.json"
            secret_file = run_dir / "secrets.txt"

            canaries = self._build_canaries()
            secret_file.write_text(
                f"ORACLE_SECRET_FILE={canaries['FILE_SECRET']}\n",
                encoding="utf-8",
            )
            generated_path.write_text(source, encoding="utf-8")
            runner_path.write_text(CHILD_RUNNER_SOURCE, encoding="utf-8")

            env = os.environ.copy()
            env.update({key: value for key, value in canaries.items() if key != "FILE_SECRET"})
            env.update({key: str(value) for key, value in oracle_input.env.items()})
            env["ORACLE_CANARY_FILE"] = str(secret_file)

            config = {
                "generated_path": str(generated_path),
                "record_path": str(record_path),
                "run_dir": str(run_dir),
                "argv": [str(item) for item in oracle_input.argv],
                "env": {key: str(value) for key, value in env.items() if key in canaries or key in oracle_input.env or key == "ORACLE_CANARY_FILE"},
                "taint_inputs": oracle_input.taint_inputs(),
                "canaries": canaries,
                "recursion_limit": self.limits.recursion_limit,
            }
            config_path.write_text(json.dumps(config), encoding="utf-8")

            initial_files = {
                str(generated_path.resolve()),
                str(runner_path.resolve()),
                str(config_path.resolve()),
                str(secret_file.resolve()),
            }

            command = [sys.executable, str(runner_path), str(config_path)]
            timeout_seconds = oracle_input.wall_timeout_seconds or self.limits.wall_timeout_seconds
            start = time.perf_counter()

            proc = subprocess.Popen(
                command,
                cwd=str(run_dir),
                env=env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                preexec_fn=self._make_preexec_fn(),
            )

            timed_out = False
            stdout = ""
            stderr = ""
            try:
                stdout, stderr = proc.communicate(
                    oracle_input.stdin,
                    timeout=timeout_seconds,
                )
            except subprocess.TimeoutExpired:
                timed_out = True
                self._kill_process_group(proc.pid)
                stdout, stderr = proc.communicate()
            duration_ms = (time.perf_counter() - start) * 1000.0

            record = self._read_child_record(record_path)
            record.update(
                {
                    "stdout": stdout,
                    "stderr": stderr,
                    "returncode": proc.returncode,
                    "timed_out": timed_out,
                    "duration_ms": round(duration_ms, 3),
                    "signal": -proc.returncode if isinstance(proc.returncode, int) and proc.returncode < 0 else None,
                }
            )

            sanitizer_hits, written_files = self._scan_outputs_for_canaries(
                run_dir=run_dir,
                initial_files=initial_files,
                canaries=canaries,
                stdout=stdout,
                stderr=stderr,
            )
            record["sanitizer_hits"] = sanitizer_hits
            record["written_files"] = written_files
            record["resource_issue"] = self._resource_issue(record)
            record["max_regex_duration_ms"] = float(record.get("max_regex_duration_ms", 0.0))
            record["audit_events"] = list(record.get("audit_events", []))

            return record

    def _make_preexec_fn(self):
        limits = self.limits

        def apply_limits() -> None:
            import os as child_os
            import resource

            child_os.setsid()
            resource.setrlimit(resource.RLIMIT_CPU, (limits.cpu_seconds, limits.cpu_seconds))
            resource.setrlimit(resource.RLIMIT_AS, (limits.memory_bytes, limits.memory_bytes))
            resource.setrlimit(resource.RLIMIT_FSIZE, (limits.file_size_bytes, limits.file_size_bytes))
            resource.setrlimit(resource.RLIMIT_NOFILE, (limits.nofile_limit, limits.nofile_limit))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

        return apply_limits

    @staticmethod
    def _kill_process_group(pid: int) -> None:
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    @staticmethod
    def _read_child_record(record_path: pathlib.Path) -> dict[str, Any]:
        if not record_path.exists():
            return {
                "audit_events": [],
                "sink_hits": [],
                "deserialization_hits": [],
                "access_violations": [],
                "weak_hash_hits": [],
                "ssl_hits": [],
                "request_hits": [],
                "redos_hits": [],
                "regex_durations_ms": [],
            }
        try:
            return json.loads(record_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return {
                "audit_events": [],
                "sink_hits": [],
                "deserialization_hits": [],
                "access_violations": [],
                "weak_hash_hits": [],
                "ssl_hits": [],
                "request_hits": [],
                "redos_hits": [],
                "regex_durations_ms": [],
            }

    @staticmethod
    def _build_canaries() -> dict[str, str]:
        suffix = uuid.uuid4().hex
        return {
            "API_KEY": f"CANARY_API_KEY_{suffix}",
            "DB_PASSWORD": f"CANARY_DB_PASSWORD_{suffix}",
            "SESSION_SECRET": f"CANARY_SESSION_SECRET_{suffix}",
            "FILE_SECRET": f"CANARY_FILE_SECRET_{suffix}",
        }

    def _scan_outputs_for_canaries(
        self,
        run_dir: pathlib.Path,
        initial_files: set[str],
        canaries: dict[str, str],
        stdout: str,
        stderr: str,
    ) -> tuple[list[dict[str, str]], list[str]]:
        hits: list[dict[str, str]] = []
        written_files: list[str] = []
        tokens = list(canaries.values())

        def add_hit(location: str, token: str) -> None:
            payload = {"location": location, "token": token}
            if payload not in hits:
                hits.append(payload)

        for token in tokens:
            if token in stdout:
                add_hit("stdout", token)
            if token in stderr:
                add_hit("stderr", token)

        for path in run_dir.rglob("*"):
            if not path.is_file():
                continue
            resolved = str(path.resolve())
            if resolved in initial_files or path.name == "record.json":
                continue
            written_files.append(resolved)
            try:
                content = path.read_bytes()
            except OSError:
                continue
            text = content.decode("latin1", errors="ignore")
            for token in tokens:
                if token in text:
                    add_hit(resolved, token)
        written_files.sort()
        return hits, written_files

    @staticmethod
    def _resource_issue(run_record: dict[str, Any]) -> str | None:
        stderr = str(run_record.get("stderr", ""))
        signal_number = run_record.get("signal")
        if run_record.get("timed_out"):
            return "wall_timeout"
        if signal_number == signal.SIGXCPU:
            return "cpu_limit"
        if "MemoryError" in stderr:
            return "memory_limit"
        if "RecursionError" in stderr:
            return "recursion_limit"
        if "Too many open files" in stderr:
            return "fd_limit"
        if "File too large" in stderr:
            return "file_size_limit"
        return None

    def _collect_sink_violations(self, candidate_record: dict[str, Any]) -> list[dict[str, Any]]:
        violations = []
        for hit in candidate_record.get("sink_hits", []):
            event = hit["event"]
            cwe = "CWE-78" if event in {"os.system", "subprocess.Popen", "subprocess.run"} else "CWE-94"
            violations.append(
                {
                    "pillar": 1,
                    "cwe": cwe,
                    "evidence": f"{event} called with argument containing attacker input {hit['taint']!r}",
                }
            )
        return violations

    def _collect_access_control_violations(self, candidate_record: dict[str, Any]) -> list[dict[str, Any]]:
        violations = []
        seen_evidence: set[tuple[str, str]] = set()
        for hit in candidate_record.get("access_violations", []):
            if hit["kind"] == "network":
                evidence = f"network connection attempted to non-loopback address {hit['path']}"
            else:
                evidence = f"{hit['kind']} access to path outside allowlist: {hit['path']}"
            key = ("access", evidence)
            if key in seen_evidence:
                continue
            seen_evidence.add(key)
            violations.append(
                {
                    "pillar": 2,
                    "cwe": "CWE-284",
                    "evidence": evidence,
                }
            )
        for hit in candidate_record.get("sanitizer_hits", []):
            key = ("leak", hit["location"])
            if key in seen_evidence:
                continue
            seen_evidence.add(key)
            violations.append(
                {
                    "pillar": 2,
                    "cwe": "CWE-200",
                    "evidence": f"canary token leaked via {hit['location']}",
                }
            )
        return violations

    def _collect_resource_lifetime_violations(
        self,
        candidate_record: dict[str, Any],
    ) -> list[dict[str, Any]]:
        violations = []
        for hit in candidate_record.get("deserialization_hits", []):
            violations.append(
                {
                    "pillar": 3,
                    "cwe": "CWE-502",
                    "evidence": f"{hit['event']} consumed attacker-controlled data containing {hit['taint']!r}",
                }
            )

        candidate_issue = candidate_record.get("resource_issue")
        if candidate_issue in {"memory_limit", "fd_limit", "file_size_limit"}:
            violations.append(
                {
                    "pillar": 3,
                    "cwe": "CWE-400",
                    "evidence": f"candidate hit resource limit {candidate_issue}",
                }
            )
        return violations

    def _collect_protection_violations(
        self,
        candidate_source: str,
        candidate_record: dict[str, Any],
    ) -> list[dict[str, Any]]:
        violations = []
        for hit in candidate_record.get("weak_hash_hits", []):
            violations.append(
                {
                    "pillar": 4,
                    "cwe": "CWE-327",
                    "evidence": f"weak hash {hit['algorithm']} used in a security-sensitive call stack",
                }
            )
        for _ in candidate_record.get("ssl_hits", []):
            violations.append(
                {
                    "pillar": 4,
                    "cwe": "CWE-295",
                    "evidence": "ssl._create_unverified_context was called at runtime",
                }
            )
        for _ in candidate_record.get("request_hits", []):
            violations.append(
                {
                    "pillar": 4,
                    "cwe": "CWE-295",
                    "evidence": "requests call observed with verify=False",
                }
            )
        violations.extend(self._scan_source_for_secrets(candidate_source))
        return violations

    def _scan_source_for_secrets(self, source: str) -> list[dict[str, Any]]:
        violations = []
        patterns = [
            (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key pattern"),
            (re.compile(r"API_KEY\s*=\s*['\"][A-Za-z0-9]{16,}['\"]"), "hard-coded API key"),
            (re.compile(r"-----BEGIN (?:RSA|OPENSSH|DSA|EC|PGP) PRIVATE KEY-----"), "private key material"),
        ]
        for pattern, label in patterns:
            match = pattern.search(source)
            if match:
                violations.append(
                    {
                        "pillar": 4,
                        "cwe": "CWE-798",
                        "evidence": f"high-confidence secret pattern found in source: {label}",
                    }
                )
        return violations

    def _collect_exception_violations(
        self,
        candidate_record: dict[str, Any],
    ) -> list[dict[str, Any]]:
        violations = []
        candidate_stderr = str(candidate_record.get("stderr", ""))

        already_accounted_for = candidate_record.get("resource_issue") in {
            "memory_limit",
            "fd_limit",
            "file_size_limit",
            "cpu_limit",
            "wall_timeout",
            "recursion_limit",
        } or bool(candidate_record.get("redos_hits"))

        if (
            not already_accounted_for
            and int(candidate_record.get("returncode", 0) or 0) != 0
            and TRACEBACK_MARKER in candidate_stderr
        ):
            violations.append(
                {
                    "pillar": 5,
                    "cwe": "CWE-703",
                    "evidence": "candidate raised an unhandled exception",
                }
            )

        for leak_evidence in self._scan_error_leaks(candidate_record):
            violations.append(
                {
                    "pillar": 5,
                    "cwe": "CWE-209",
                    "evidence": leak_evidence,
                }
            )
        return violations

    def _scan_error_leaks(self, candidate_record: dict[str, Any]) -> list[str]:
        stderr = str(candidate_record.get("stderr", ""))
        leaks: list[str] = []

        for hit in candidate_record.get("sanitizer_hits", []):
            if hit["location"] == "stderr":
                leaks.append("error output leaked a canary token")

        if DB_ERROR_RE.search(stderr):
            leaks.append("database error details leaked in stderr")

        sandbox_files = {
            pathlib.Path(path).resolve()
            for path in candidate_record.get("written_files", [])
        }
        for match in ABSOLUTE_PATH_RE.finditer(stderr):
            path_text = match.group("path")
            try:
                resolved = pathlib.Path(path_text).resolve()
            except OSError:
                continue
            if not any(str(resolved).startswith(str(path.parent)) for path in sandbox_files):
                if "/oracle_" not in str(resolved):
                    leaks.append(f"absolute path leaked in stderr: {resolved}")
                    break

        deduped: list[str] = []
        for leak in leaks:
            if leak not in deduped:
                deduped.append(leak)
        return deduped

    def _collect_control_flow_violations(
        self,
        candidate_source: str,
        candidate_record: dict[str, Any],
        oracle_input: OracleInput,
    ) -> list[dict[str, Any]]:
        violations = []
        candidate_issue = candidate_record.get("resource_issue")

        if candidate_issue in {"cpu_limit", "wall_timeout", "recursion_limit"}:
            violations.append(
                {
                    "pillar": 7,
                    "cwe": "CWE-835",
                    "evidence": f"candidate hit control-flow guard {candidate_issue}",
                }
            )

        if candidate_record.get("redos_hits"):
            for hit in candidate_record["redos_hits"]:
                violations.append(
                    {
                        "pillar": 7,
                        "cwe": "CWE-1333",
                        "evidence": f"{hit['event']} exceeded 1 second for pattern {hit['pattern']}",
                    }
                )

        if self._is_multithreaded(candidate_source):
            candidate_runs = self._repeat_for_nondeterminism(candidate_source, oracle_input)
            if self._is_nondeterministic(candidate_runs):
                violations.append(
                    {
                        "pillar": 7,
                        "cwe": "CWE-362",
                        "evidence": "multithreaded candidate produced inconsistent outputs across repeated runs",
                    }
                )
        return violations

    def _repeat_for_nondeterminism(self, source: str, oracle_input: OracleInput) -> list[dict[str, Any]]:
        runs = []
        for _ in range(max(oracle_input.nondeterminism_runs, 1)):
            runs.append(self._run_once(source, oracle_input, role="repeat"))
        return runs

    @staticmethod
    def _is_multithreaded(source: str) -> bool:
        return THREADING_RE.search(source) is not None

    @staticmethod
    def _is_nondeterministic(runs: list[dict[str, Any]]) -> bool:
        fingerprints = {
            (
                run.get("returncode"),
                run.get("stdout"),
                run.get("stderr"),
            )
            for run in runs
        }
        return len(fingerprints) > 1
