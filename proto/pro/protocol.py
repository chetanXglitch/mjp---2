import os
import socket
import struct
import time

MAGIC_HEADER = b'ZAMBOT'  # 6 bytes magic header
HEADER_FORMAT = ">6s B B I B I H"
# >      - big-endian
# 6s     - magic header (6 bytes)
# B      - version
# B      - flags
# I      - request ID (4 bytes)
# B      - command code / status code (in response)
# I      - payload length
# H      - reserved (2 bytes)

HEADER_SIZE = struct.calcsize(HEADER_FORMAT)  # 19 bytes
PROTOCOL_VERSION = 0x01
DEFAULT_AGENT_PORT = int(os.environ.get("ZAMBOT_AGENT_PORT", "23033"))
DEFAULT_AGENT_HTTP_PORT = int(os.environ.get("ZAMBOT_AGENT_HTTP_PORT", "23034"))
MAX_PAYLOAD_SIZE = 100 * 1024 * 1024  # 100 MB safety cap against malformed headers

# Flag bits
FLAG_COMPRESSED = 0x01  # Payload is compressed with zlib
FLAG_ERROR = 0x02       # Response payload contains structured error details

# Basic command codes
CMD_OS_INFO = 0x01
CMD_LIST_PRODUCTS = 0x02
CMD_NETWORK_SCAN = 0x03
CMD_SYSTEM_DIAG = 0x04
CMD_FULL_OS_INFO = 0x05
CMD_FULL_NETWORK_INFO = 0x06
CMD_GET_POWERSHELL_HISTORY = 0x07
CMD_GET_OS_INFO_SECTION = 0x08  # Get a specific section of OS info

# OS Info command codes
CMD_GET_OS_INFO = 0x10
CMD_GET_AMSI_PROVIDERS = 0x11
CMD_GET_REGISTERED_ANTIVIRUS = 0x12
CMD_GET_WINDOWS_DEFENDER_SETTINGS = 0x13
CMD_GET_AUTO_RUN_EXECUTABLES = 0x14
CMD_GET_CERTIFICATES = 0x15
CMD_GET_ENVIRONMENT_VARIABLES = 0x16
CMD_LIST_USER_FOLDERS = 0x17
CMD_GET_FILE_VERSION = 0x18
CMD_GET_INSTALLED_HOTFIXES = 0x19
CMD_GET_INSTALLED_PRODUCTS = 0x1A
CMD_GET_NON_EMPTY_LOCAL_GROUPS = 0x1B
CMD_GET_LOCAL_USERS = 0x1C
CMD_GET_MS_UPDATES = 0x1D
CMD_GET_NTLM_SETTINGS = 0x1E
CMD_GET_RDP_CONNECTIONS = 0x1F
CMD_GET_SECURE_BOOT_INFO = 0x20
CMD_GET_SYSMON_CONFIG = 0x21
CMD_GET_UAC_POLICIES = 0x22
CMD_GET_AUDIT_POLICY = 0x23
CMD_GET_FIREWALL_RULES = 0x24
CMD_GET_RUNNING_PROCESSES = 0x25
CMD_GET_INSTALLED_SOFTWARE_JSON = 0x26  # Structured JSON software inventory

# Network Info command codes
CMD_ARP_SCAN = 0x30
CMD_DNS_CACHE = 0x31
CMD_WINDOWS_NETWORK_PROFILE = 0x32
CMD_NETWORK_SHARES = 0x33
CMD_TCP_UDP_CONNECTIONS = 0x34
CMD_RPC_SERVICE_CHECK = 0x35
CMD_PORT_SCANNER = 0x36
CMD_BANNER_GRABBER = 0x37
CMD_PORT_SCAN = 0x38  # Comprehensive port scan with service detection

# Memory Protection Analysis
CMD_ANALYZE_PROCESS_MEMORY = 0x40

# Vulnerability Scanning
CMD_VULNERABILITY_SCAN = 0x50

# Commands that return JSON payloads (used for structured error responses)
JSON_COMMANDS = {
    CMD_VULNERABILITY_SCAN,
    CMD_PORT_SCAN,
    CMD_GET_INSTALLED_SOFTWARE_JSON,
}

# Commands considered complex / potentially long-running
COMPLEX_COMMANDS = {
    CMD_SYSTEM_DIAG,
    CMD_FULL_OS_INFO,
    CMD_FULL_NETWORK_INFO,
    CMD_GET_OS_INFO_SECTION,
    CMD_GET_RUNNING_PROCESSES,
    CMD_ANALYZE_PROCESS_MEMORY,
    CMD_PORT_SCAN,
    CMD_VULNERABILITY_SCAN,
    CMD_GET_INSTALLED_SOFTWARE_JSON,
}

CMD_NAMES = {
    value: name
    for name, value in list(globals().items())
    if name.startswith("CMD_") and isinstance(value, int)
}


class ProtocolError(Exception):
    """Raised when a ZAMBOT protocol frame is invalid, truncated, or exceeds limits."""


def get_cmd_name(cmd_code):
    """Return human-readable command constant name for a numeric command code."""
    return CMD_NAMES.get(cmd_code, f"UNKNOWN_CMD_0x{cmd_code:02X}")


def pack_header(version, flags, req_id, code, payload_len, reserved=0):
    """Pack a ZAMBOT protocol header."""
    if payload_len < 0 or payload_len > MAX_PAYLOAD_SIZE:
        raise ProtocolError(f"Invalid payload length: {payload_len} bytes (max {MAX_PAYLOAD_SIZE})")
    return struct.pack(
        HEADER_FORMAT,
        MAGIC_HEADER,
        version & 0xFF,
        flags & 0xFF,
        req_id & 0xFFFFFFFF,
        code & 0xFF,
        payload_len,
        reserved & 0xFFFF,
    )


def unpack_header(header_bytes):
    """Unpack and validate a ZAMBOT protocol header."""
    if len(header_bytes) != HEADER_SIZE:
        raise ProtocolError(
            f"Incomplete protocol header: received {len(header_bytes)} of {HEADER_SIZE} bytes"
        )
    magic, version, flags, req_id, code, payload_len, reserved = struct.unpack(
        HEADER_FORMAT, header_bytes
    )
    if magic != MAGIC_HEADER:
        raise ProtocolError(
            f"Invalid magic header: expected {MAGIC_HEADER!r}, got {magic!r}"
        )
    if payload_len > MAX_PAYLOAD_SIZE:
        raise ProtocolError(
            f"Payload length {payload_len} exceeds safety limit of {MAX_PAYLOAD_SIZE} bytes"
        )
    return magic, version, flags, req_id, code, payload_len, reserved


def recv_exact(sock, num_bytes, deadline=None, chunk_size=65536):
    """
    Receive exactly num_bytes from a TCP socket.

    Loops across short TCP reads and respects an optional monotonic deadline
    so multi-chunk frames are never silently truncated.
    Raises ProtocolError on premature EOF / incomplete payload, or socket.timeout on timeout.
    """
    if num_bytes < 0:
        raise ProtocolError(f"Negative byte count requested: {num_bytes}")
    if num_bytes == 0:
        return b""

    buf = bytearray()
    remaining = num_bytes
    while remaining > 0:
        if deadline is not None:
            left = deadline - time.monotonic()
            if left <= 0:
                raise socket.timeout(
                    f"Timed out receiving data: got {len(buf)} of {num_bytes} bytes"
                )
            sock.settimeout(max(0.5, min(left, sock.gettimeout() or left)))

        chunk = sock.recv(min(chunk_size, remaining))
        if not chunk:
            raise ProtocolError(
                f"Connection closed prematurely: received {len(buf)} of {num_bytes} bytes"
            )
        buf.extend(chunk)
        remaining -= len(chunk)

    return bytes(buf)
