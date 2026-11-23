import json
import queue
import threading
import uuid

MCP_PROTOCOL_VERSION = "2024-11-05"


class ProviderStartupError(RuntimeError):
    pass


def _read_response(stdout, request_id, timeout):
    result_queue = queue.Queue(maxsize=1)

    def read_response():
        try:
            while True:
                line = stdout.readline()
                if not line:
                    raise EOFError
                try:
                    message = json.loads(line)
                except (TypeError, ValueError):
                    continue
                if isinstance(message, dict) and message.get("id") == request_id:
                    result_queue.put(message)
                    return
        except Exception as exc:
            result_queue.put(exc)

    reader = threading.Thread(target=read_response, daemon=True)
    reader.start()
    try:
        response = result_queue.get(timeout=timeout)
    except queue.Empty:
        raise ProviderStartupError("MCP initialization timed out") from None
    if isinstance(response, Exception):
        raise ProviderStartupError("Provider exited during MCP initialization") from None
    return response


def initialize_mcp_provider(process, timeout=10):
    init_id = f"runtime-shield-init-{uuid.uuid4()}"
    init_request = {
        "jsonrpc": "2.0",
        "id": init_id,
        "method": "initialize",
        "params": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "clientInfo": {"name": "runtime-shield-gateway", "version": "1.0"},
            "capabilities": {},
        },
    }

    try:
        process.stdin.write(json.dumps(init_request) + "\n")
        process.stdin.flush()
        init_response = _read_response(process.stdout, init_id, timeout)
        init_result = init_response.get("result")
        if (
            "error" in init_response
            or not isinstance(init_result, dict)
            or init_result.get("protocolVersion") != MCP_PROTOCOL_VERSION
            or not isinstance(init_result.get("capabilities"), dict)
            or not isinstance(init_result.get("serverInfo"), dict)
        ):
            raise ProviderStartupError("MCP initialize returned an invalid response")

        process.stdin.write(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "method": "notifications/initialized",
                    "params": {},
                }
            )
            + "\n"
        )
        process.stdin.flush()

        tools_id = f"runtime-shield-tools-{uuid.uuid4()}"
        process.stdin.write(
            json.dumps(
                {"jsonrpc": "2.0", "id": tools_id, "method": "tools/list"}
            )
            + "\n"
        )
        process.stdin.flush()
        tools_response = _read_response(process.stdout, tools_id, timeout)
        tools_result = tools_response.get("result")
        if (
            "error" in tools_response
            or not isinstance(tools_result, dict)
            or not isinstance(tools_result.get("tools"), list)
            or any(
                not isinstance(tool, dict) or not isinstance(tool.get("name"), str)
                for tool in tools_result["tools"]
            )
        ):
            raise ProviderStartupError("MCP tools/list returned an invalid response")
        return init_result
    except ProviderStartupError:
        raise
    except Exception as exc:
        raise ProviderStartupError(
            f"MCP initialization failed ({type(exc).__name__})"
        ) from None


class ProviderProcessManager:
    def __init__(
        self,
        processes,
        launcher,
        output_relay,
        stderr_relay,
        initializer=initialize_mcp_provider,
        thread_factory=threading.Thread,
    ):
        self.processes = processes
        self.launcher = launcher
        self.output_relay = output_relay
        self.stderr_relay = stderr_relay
        self.initializer = initializer
        self.thread_factory = thread_factory
        self.initialization_results = {}
        self._locks = {}
        self._locks_guard = threading.Lock()

    def _provider_lock(self, provider_name):
        with self._locks_guard:
            return self._locks.setdefault(provider_name, threading.RLock())

    @staticmethod
    def _validate_process(process):
        if process is None:
            raise ProviderStartupError("Provider launcher returned no process")
        if any(getattr(process, stream, None) is None for stream in ("stdin", "stdout", "stderr")):
            raise ProviderStartupError("Provider process streams are unavailable")
        is_alive = getattr(process, "is_alive", None)
        if callable(is_alive):
            if not is_alive():
                raise ProviderStartupError("Provider process exited during startup")
        elif callable(getattr(process, "poll", None)) and process.poll() is not None:
            raise ProviderStartupError("Provider process exited during startup")

    def _attach_relays(self, provider_name, process):
        output_thread = self.thread_factory(
            target=self.output_relay,
            args=(provider_name, process),
            daemon=True,
        )
        stderr_thread = self.thread_factory(
            target=self.stderr_relay,
            args=(provider_name, process),
            daemon=True,
        )
        output_thread.start()
        stderr_thread.start()

    def start(
        self,
        provider_name,
        command,
        cwd,
        env,
        allowed_paths,
        *,
        initialize=True,
        on_registered=None,
    ):
        with self._provider_lock(provider_name):
            candidate = None
            previous = self.processes.get(provider_name)
            try:
                candidate = self.launcher(
                    command,
                    cwd=cwd,
                    env=env,
                    allowed_paths=allowed_paths,
                    provider_name=provider_name,
                )
                self._validate_process(candidate)
                init_result = self.initializer(candidate) if initialize else None
                self._validate_process(candidate)
                self._attach_relays(provider_name, candidate)
                self._validate_process(candidate)

                if previous is not None:
                    self.processes.pop(provider_name, None)
                    self.initialization_results.pop(provider_name, None)
                    previous.terminate()

                if on_registered is not None:
                    on_registered()

                self.processes[provider_name] = candidate
                if init_result is not None:
                    self.initialization_results[provider_name] = init_result
                return candidate
            except Exception as exc:
                self.processes.pop(provider_name, None)
                self.initialization_results.pop(provider_name, None)
                cleanup_errors = []
                cleaned = []
                for process in (candidate, previous):
                    if process is None or any(process is item for item in cleaned):
                        continue
                    cleaned.append(process)
                    try:
                        process.terminate()
                    except Exception as cleanup_exc:
                        cleanup_errors.append(type(cleanup_exc).__name__)

                if isinstance(exc, ProviderStartupError):
                    message = str(exc)
                else:
                    message = f"Provider startup failed ({type(exc).__name__})"
                if cleanup_errors:
                    message += "; cleanup failed"
                raise ProviderStartupError(message) from None
