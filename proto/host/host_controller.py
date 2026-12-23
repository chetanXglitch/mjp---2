import argparse
import json
import logging
import os
import socket
import struct
import sys
import time
import zlib

# Fix imports to use absolute paths
current_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if current_dir not in sys.path:
    sys.path.insert(0, current_dir)

from proto.pro.protocol import (  # noqa: E402
    CMD_BANNER_GRABBER,
    CMD_FULL_NETWORK_INFO,
    CMD_FULL_OS_INFO,
    CMD_GET_INSTALLED_SOFTWARE_JSON,
    CMD_GET_OS_INFO_SECTION,
    CMD_GET_POWERSHELL_HISTORY,
    CMD_GET_RUNNING_PROCESSES,
    CMD_LIST_PRODUCTS,
    CMD_NAMES,
    CMD_OS_INFO,
    CMD_PORT_SCAN,
    CMD_PORT_SCANNER,
    CMD_SYSTEM_DIAG,
    CMD_VULNERABILITY_SCAN,
    CMD_ANALYZE_PROCESS_MEMORY,
    COMPLEX_COMMANDS,
    DEFAULT_AGENT_PORT,
    FLAG_COMPRESSED,
    FLAG_ERROR,
    HEADER_FORMAT,
    HEADER_SIZE,
    MAGIC_HEADER,
    PROTOCOL_VERSION,
    ProtocolError,
    get_cmd_name,
    pack_header,
    recv_exact,
    unpack_header,
)
from proto.host.utils import build_request_header  # noqa: E402

logger = logging.getLogger(__name__)


def parse_header(data):
    """Unpack and validate a ZAMBOT response header."""
    return unpack_header(data)


def _default_read_timeout(cmd_code, payload_bytes=b""):
    """Select an appropriate read timeout based on command code and scan type."""
    if cmd_code == CMD_VULNERABILITY_SCAN:
        scan_type = (payload_bytes or b"").decode("utf-8", errors="ignore").strip().lower()
        if scan_type == "quick":
            return int(os.environ.get("ZAMBOT_TIMEOUT_QUICK", "120"))
        if scan_type == "deep":
            return int(os.environ.get("ZAMBOT_TIMEOUT_DEEP", "420"))
        return int(os.environ.get("ZAMBOT_TIMEOUT_STANDARD", "240"))
    if cmd_code == CMD_PORT_SCAN:
        return int(os.environ.get("ZAMBOT_TIMEOUT_PORT_SCAN", "300"))
    if cmd_code in COMPLEX_COMMANDS:
        return int(os.environ.get("ZAMBOT_TIMEOUT_COMPLEX", "180"))
    return int(os.environ.get("ZAMBOT_TIMEOUT_DEFAULT", "90"))


def _configure_keepalive(sock):
    """Enable TCP keepalive to prevent idle NAT/firewall drops during long scans."""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "SIO_KEEPALIVE_VALS"):
            sock.ioctl(socket.SIO_KEEPALIVE_VALS, (1, 10000, 5000))
    except OSError:
        pass


def send_request_detailed(
    cmd_code,
    target_ip="127.0.0.1",
    target_port=DEFAULT_AGENT_PORT,
    payload=b"",
    connect_timeout=15,
    read_timeout=None,
    max_retries=1,
    verbose=False,
):
    """
    Send a framed request to the ZAMBOT agent and return a structured result dict.

    Handles exact multi-chunk header/payload reads, magic header validation,
    zlib decompression when FLAG_COMPRESSED is set, agent error status codes,
    and detailed stage-aware error diagnostics.
    """
    if isinstance(payload, str):
        payload_bytes = payload.encode("utf-8")
    elif payload is None:
        payload_bytes = b""
    else:
        payload_bytes = bytes(payload)

    effective_read_timeout = (
        read_timeout if read_timeout is not None else _default_read_timeout(cmd_code, payload_bytes)
    )
    cmd_name = get_cmd_name(cmd_code)
    start_ts = time.monotonic()

    result = {
        "ok": False,
        "status_code": None,
        "flags": 0,
        "req_id": 1,
        "compressed": False,
        "payload_len": 0,
        "raw_len": 0,
        "data": None,
        "text": None,
        "error": None,
        "error_type": None,
        "stage": "connect",
        "elapsed_seconds": 0.0,
        "target": f"{target_ip}:{target_port}",
        "cmd_code": cmd_code,
        "cmd_name": cmd_name,
    }

    if verbose:
        logger.info(
            "Connecting to agent at %s:%s for %s (0x%02X), payload=%d bytes, read_timeout=%ss",
            target_ip,
            target_port,
            cmd_name,
            cmd_code,
            len(payload_bytes),
            effective_read_timeout,
        )

    sock = None
    try:
        # 1. Connect with retry for transient connection failures
        last_conn_err = None
        for attempt in range(max(1, max_retries + 1)):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(connect_timeout)
                sock.connect((target_ip, target_port))
                _configure_keepalive(sock)
                last_conn_err = None
                break
            except (socket.timeout, ConnectionRefusedError, OSError) as exc:
                last_conn_err = exc
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                    sock = None
                if attempt < max_retries:
                    time.sleep(1.0)

        if last_conn_err is not None:
            result["elapsed_seconds"] = round(time.monotonic() - start_ts, 3)
            if isinstance(last_conn_err, ConnectionRefusedError):
                result["error_type"] = "connection_refused"
                result["error"] = (
                    f"Connection refused by {target_ip}:{target_port}. "
                    "Ensure the ZAMBOT agent listener is running and firewall allows TCP port "
                    f"{target_port}."
                )
            elif isinstance(last_conn_err, socket.timeout):
                result["error_type"] = "timeout"
                result["error"] = (
                    f"Timed out connecting to agent at {target_ip}:{target_port} "
                    f"after {connect_timeout}s."
                )
            else:
                result["error_type"] = "network"
                result["error"] = (
                    f"Network error connecting to {target_ip}:{target_port}: {last_conn_err}"
                )
            logger.error("Agent connection failed [%s] at %s: %s", cmd_name, result["target"], result["error"])
            return result

        # 2. Send request header + payload
        result["stage"] = "send"
        header = pack_header(PROTOCOL_VERSION, 0, result["req_id"], cmd_code, len(payload_bytes))
        sock.settimeout(max(30, connect_timeout))
        sock.sendall(header + payload_bytes)

        # 3. Receive full response header (exact HEADER_SIZE bytes)
        result["stage"] = "recv_header"
        deadline = time.monotonic() + effective_read_timeout
        sock.settimeout(effective_read_timeout)
        response_header = recv_exact(sock, HEADER_SIZE, deadline=deadline, chunk_size=HEADER_SIZE)

        # 4. Validate and parse response header
        result["stage"] = "parse_header"
        magic, version, flags, req_id, status_code, payload_len, reserved = unpack_header(response_header)
        result["flags"] = flags
        result["req_id"] = req_id
        result["status_code"] = status_code
        result["payload_len"] = payload_len
        result["compressed"] = bool(flags & FLAG_COMPRESSED)

        if verbose:
            logger.info(
                "Response header from %s: version=%s flags=0x%02X status=%s payload_len=%d compressed=%s",
                result["target"],
                version,
                flags,
                status_code,
                payload_len,
                result["compressed"],
            )

        # 5. Receive full payload (exact payload_len bytes — loops across ALL TCP chunks)
        result["stage"] = "recv_payload"
        raw_payload = recv_exact(sock, payload_len, deadline=deadline, chunk_size=65536) if payload_len > 0 else b""
        result["raw_len"] = len(raw_payload)

        # 6. Decompress if FLAG_COMPRESSED is set
        if result["compressed"]:
            result["stage"] = "decompress"
            try:
                data = zlib.decompress(raw_payload)
                if verbose:
                    logger.info(
                        "Decompressed payload from %d to %d bytes",
                        len(raw_payload),
                        len(data),
                    )
            except zlib.error as exc:
                result["error_type"] = "decompression"
                result["error"] = (
                    f"Failed to decompress agent response ({len(raw_payload)} bytes): {exc}"
                )
                result["elapsed_seconds"] = round(time.monotonic() - start_ts, 3)
                logger.error("Decompression failed [%s]: %s", cmd_name, result["error"])
                return result
        else:
            data = raw_payload

        result["data"] = data

        # 7. Decode UTF-8 text when possible (preserve raw bytes in result["data"])
        result["stage"] = "decode"
        try:
            text = data.decode("utf-8")
            result["text"] = text
        except UnicodeDecodeError:
            text = data.decode("utf-8", errors="replace")
            result["text"] = text
            logger.warning("Agent response for %s contained non-UTF-8 bytes; decoded with replacements", cmd_name)

        # 8. Check agent-level status code or FLAG_ERROR
        if status_code != 0 or (flags & FLAG_ERROR):
            result["stage"] = "agent_execution"
            result["error_type"] = "agent_error"
            detail = text.strip()
            try:
                parsed_err = json.loads(detail)
                if isinstance(parsed_err, dict) and parsed_err.get("error"):
                    detail = parsed_err["error"]
            except (ValueError, TypeError):
                pass
            result["error"] = f"Agent returned error status {status_code}: {detail or 'No details provided'}"
            result["elapsed_seconds"] = round(time.monotonic() - start_ts, 3)
            logger.error("Agent execution error [%s] on %s: %s", cmd_name, result["target"], result["error"])
            return result

        result["ok"] = True
        result["stage"] = "complete"
        result["elapsed_seconds"] = round(time.monotonic() - start_ts, 3)
        return result

    except socket.timeout as exc:
        result["elapsed_seconds"] = round(time.monotonic() - start_ts, 3)
        result["error_type"] = "timeout"
        result["error"] = (
            f"Timed out at stage '{result['stage']}' waiting for agent {target_ip}:{target_port} "
            f"({cmd_name}, limit={effective_read_timeout}s): {exc}"
        )
        logger.error("%s", result["error"])
        return result
    except ProtocolError as exc:
        result["elapsed_seconds"] = round(time.monotonic() - start_ts, 3)
        result["error_type"] = "protocol"
        result["error"] = (
            f"Protocol error at stage '{result['stage']}' with agent {target_ip}:{target_port} "
            f"({cmd_name}): {exc}"
        )
        logger.error("%s", result["error"])
        return result
    except (ConnectionResetError, BrokenPipeError, OSError) as exc:
        result["elapsed_seconds"] = round(time.monotonic() - start_ts, 3)
        result["error_type"] = "network"
        result["error"] = (
            f"Connection error at stage '{result['stage']}' with agent {target_ip}:{target_port} "
            f"({cmd_name}): {exc}"
        )
        logger.error("%s", result["error"])
        return result
    except Exception as exc:
        result["elapsed_seconds"] = round(time.monotonic() - start_ts, 3)
        result["error_type"] = "unexpected"
        result["error"] = (
            f"Unexpected error at stage '{result['stage']}' communicating with "
            f"{target_ip}:{target_port} ({cmd_name}): {type(exc).__name__}: {exc}"
        )
        logger.exception("%s", result["error"])
        return result
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def send_request(
    cmd_code,
    target_ip="127.0.0.1",
    target_port=DEFAULT_AGENT_PORT,
    payload=b"",
    verbose=False,
    connect_timeout=15,
    read_timeout=None,
):
    """
    Backwards-compatible wrapper that returns raw decompressed payload bytes or None on error.
    """
    res = send_request_detailed(
        cmd_code=cmd_code,
        target_ip=target_ip,
        target_port=target_port,
        payload=payload,
        connect_timeout=connect_timeout,
        read_timeout=read_timeout,
        verbose=verbose,
    )
    if res["ok"]:
        return res["data"]
    if verbose and res.get("error"):
        print(f"Error: {res['error']}")
    return None


def send_command_detailed(
    target_ip,
    cmd_code,
    payload="",
    target_port=DEFAULT_AGENT_PORT,
    connect_timeout=15,
    read_timeout=None,
    max_retries=1,
    verbose=False,
):
    """Send a command and return the full structured response dict."""
    return send_request_detailed(
        cmd_code=cmd_code,
        target_ip=target_ip,
        target_port=target_port,
        payload=payload,
        connect_timeout=connect_timeout,
        read_timeout=read_timeout,
        max_retries=max_retries,
        verbose=verbose,
    )


def send_command(target_ip, cmd_code, payload="", verbose=False, target_port=DEFAULT_AGENT_PORT, read_timeout=None):
    """
    Backwards-compatible command helper returning decoded UTF-8 string (or bytes) or None on error.
    """
    res = send_request_detailed(
        cmd_code=cmd_code,
        target_ip=target_ip,
        target_port=target_port,
        payload=payload,
        read_timeout=read_timeout,
        verbose=verbose,
    )
    if not res["ok"]:
        if verbose and res.get("error"):
            print(f"Error: {res['error']}")
        return None
    try:
        return res["data"].decode("utf-8")
    except UnicodeDecodeError:
        if verbose:
            print("Warning: Could not decode response as UTF-8, returning raw bytes")
        return res["data"]


def get_command_name(cmd_code):
    """Get the friendly command name from the command code."""
    return get_cmd_name(cmd_code).replace("CMD_", "").replace("_", " ").title()


def list_available_commands():
    """List all available commands."""
    print("\nAvailable Commands:")
    print("-" * 50)

    os_commands = []
    network_commands = []
    basic_commands = []

    for cmd_code, name in CMD_NAMES.items():
        cmd_name = name.replace("CMD_", "").replace("_", " ").title()
        if 0x10 <= cmd_code <= 0x2F:
            os_commands.append((cmd_name, cmd_code))
        elif 0x30 <= cmd_code <= 0x4F:
            network_commands.append((cmd_name, cmd_code))
        else:
            basic_commands.append((cmd_name, cmd_code))

    print("\nBasic / Vulnerability Commands:")
    for cmd_name, cmd_code in sorted(basic_commands, key=lambda x: x[1]):
        print(f"  {cmd_code:02X}: {cmd_name}")

    print("\nOS Info Commands:")
    for cmd_name, cmd_code in sorted(os_commands, key=lambda x: x[1]):
        print(f"  {cmd_code:02X}: {cmd_name}")

    print("\nNetwork Info Commands:")
    for cmd_name, cmd_code in sorted(network_commands, key=lambda x: x[1]):
        print(f"  {cmd_code:02X}: {cmd_name}")


def run_command(args):
    """Run a specific command."""
    if args.list_commands:
        list_available_commands()
        return

    if args.command is None:
        print("Error: No command specified. Use --list-commands to see available commands.")
        return

    cmd_code = args.command
    target_ip = args.target
    target_port = args.port

    print(f"\n=== Running {get_command_name(cmd_code)} ===")
    print(f"Target: {target_ip}:{target_port}")

    if cmd_code in (CMD_PORT_SCANNER, CMD_BANNER_GRABBER, CMD_FULL_NETWORK_INFO):
        scan_ip = args.scan_ip if args.scan_ip else target_ip
        payload = scan_ip.encode("utf-8")
        print(f"Scanning IP: {scan_ip}")
    elif args.payload:
        payload = args.payload.encode("utf-8")
    else:
        payload = b""

    res = send_request_detailed(cmd_code, target_ip, target_port, payload, verbose=True)
    if res["ok"]:
        print(f"Success ({len(res['data'])} bytes, compressed={res['compressed']}, {res['elapsed_seconds']}s)")
        print((res["text"] or "")[:2000])
    else:
        print(f"Failed [{res['stage']}]: {res['error']}")


def run_all_commands(args):
    """Run all basic commands."""
    target_ip = args.target
    target_port = args.port

    basic_commands = [
        (CMD_OS_INFO, "Basic OS Info"),
        (CMD_GET_POWERSHELL_HISTORY, "PowerShell History"),
        (CMD_LIST_PRODUCTS, "Installed Products"),
        (CMD_SYSTEM_DIAG, "System Diagnostic"),
    ]

    for cmd_code, cmd_name in basic_commands:
        print(f"\n=== {cmd_name} ===")
        print(f"Target: {target_ip}:{target_port}")
        res = send_request_detailed(cmd_code, target_ip, target_port, verbose=True)
        print("OK" if res["ok"] else f"FAILED: {res['error']}")

    print("\n=== Full OS Report ===")
    res = send_request_detailed(CMD_FULL_OS_INFO, target_ip, target_port, verbose=True)
    print("OK" if res["ok"] else f"FAILED: {res['error']}")

    scan_ip = args.scan_ip if args.scan_ip else target_ip
    print("\n=== Full Network Report ===")
    res = send_request_detailed(CMD_FULL_NETWORK_INFO, target_ip, target_port, scan_ip.encode("utf-8"), verbose=True)
    print("OK" if res["ok"] else f"FAILED: {res['error']}")


def main():
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    parser = argparse.ArgumentParser(description="System Vulnerability Assessment Tool - Host Controller")
    parser.add_argument("--target", "-t", default="127.0.0.1", help="Target IP address (default: 127.0.0.1)")
    parser.add_argument("--port", "-p", type=int, default=DEFAULT_AGENT_PORT, help=f"Target port (default: {DEFAULT_AGENT_PORT})")
    parser.add_argument("--scan-ip", "-s", help="IP address to scan for network commands (default: same as target)")
    parser.add_argument("--payload", help="Optional text payload for command (e.g. 'quick', 'standard', 'deep')")
    parser.add_argument("--command", "-c", type=lambda x: int(x, 0), help="Command code to run (e.g. 0x50 or 80)")
    parser.add_argument("--list-commands", "-l", action="store_true", help="List all available commands")
    parser.add_argument("--all", "-a", action="store_true", help="Run all basic commands")

    args = parser.parse_args()

    if len(sys.argv) == 1:
        print("Running in default mode - executing all basic commands")
        args.all = True
        run_all_commands(args)
    elif args.all:
        run_all_commands(args)
    else:
        run_command(args)


if __name__ == "__main__":
    main()
