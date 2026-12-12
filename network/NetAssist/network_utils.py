"""Validated, bounded network diagnostic operations for the NetAssist web app."""

import ipaddress
import platform
import re
import socket
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple


MAX_HOST_LENGTH = 253
MAX_DIAGNOSTIC_SECONDS = 20
HOST_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


class DiagnosticError(ValueError):
    """An expected input or network-operation error safe to show to a user."""


def validate_host(value: Any) -> str:
    """Normalize and validate a single IP address or DNS hostname."""
    if not isinstance(value, str):
        raise DiagnosticError("Enter an IP address or hostname.")
    host = value.strip()
    if not host or len(host) > MAX_HOST_LENGTH:
        raise DiagnosticError("Enter a non-empty hostname or IP address (maximum 253 characters).")
    if host.startswith("-") or any(character.isspace() for character in host) or any(
        character in host for character in ("/", "\\", ";", "&", "|", "$", "`", "\x00")
    ):
        raise DiagnosticError("The destination contains invalid characters.")

    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass

    hostname = host[:-1] if host.endswith(".") else host
    try:
        ascii_hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise DiagnosticError("Enter a valid DNS hostname or IP address.") from exc
    if len(ascii_hostname) > MAX_HOST_LENGTH:
        raise DiagnosticError("The hostname is too long.")
    labels = ascii_hostname.split(".")
    if not labels or any(not HOST_LABEL.fullmatch(label) for label in labels):
        raise DiagnosticError("Enter a valid DNS hostname or IP address.")
    return ascii_hostname


def resolve_host(host: str) -> Dict[str, Any]:
    """Resolve a validated host using the system resolver."""
    normalized = validate_host(host)
    try:
        literal = ipaddress.ip_address(normalized)
    except ValueError:
        literal = None

    if literal is not None:
        addresses = [str(literal)]
        canonical_name = normalized
        try:
            canonical_name = socket.gethostbyaddr(normalized)[0] or normalized
        except (socket.herror, socket.gaierror, OSError):
            pass
    else:
        try:
            results = socket.getaddrinfo(
                normalized,
                None,
                family=socket.AF_UNSPEC,
                type=socket.SOCK_STREAM,
                flags=getattr(socket, "AI_CANONNAME", 0),
            )
        except socket.gaierror as exc:
            raise DiagnosticError(f"DNS resolution failed: {exc}") from exc
        addresses = []
        canonical_name = normalized
        for family, _socktype, _protocol, canonname, sockaddr in results:
            address = sockaddr[0].split("%", 1)[0]
            if address not in addresses:
                addresses.append(address)
            if canonname and canonical_name == normalized:
                canonical_name = canonname.rstrip(".")
        if not addresses:
            raise DiagnosticError("DNS resolution returned no IP addresses.")

    ipv4 = [address for address in addresses if ipaddress.ip_address(address).version == 4]
    ipv6 = [address for address in addresses if ipaddress.ip_address(address).version == 6]
    return {
        "input": host.strip(),
        "canonical_name": canonical_name,
        "addresses": addresses,
        "ipv4": ipv4,
        "ipv6": ipv6,
    }


def classify_address(address: str) -> Dict[str, Any]:
    """Return standard IPv4/IPv6 properties for an address."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError as exc:
        raise DiagnosticError("Enter a valid IPv4 or IPv6 address.") from exc
    if parsed.is_loopback:
        classification = "Loopback"
    elif parsed.is_link_local:
        classification = "Link-local"
    elif parsed.is_multicast:
        classification = "Multicast"
    elif parsed.is_reserved:
        classification = "Reserved"
    elif parsed.is_private:
        classification = "Private"
    elif parsed.is_global:
        classification = "Public"
    else:
        classification = "Special-use"
    return {
        "address": str(parsed),
        "version": "IPv4" if parsed.version == 4 else "IPv6",
        "classification": classification,
        "is_private": parsed.is_private,
        "is_global": parsed.is_global,
        "is_loopback": parsed.is_loopback,
        "network": str(ipaddress.ip_network(f"{parsed}/{parsed.max_prefixlen}", strict=False)),
    }


def analyze_ip(value: str) -> Dict[str, Any]:
    """Resolve a hostname or classify a literal IP address."""
    normalized = validate_host(value)
    try:
        parsed = ipaddress.ip_address(normalized)
    except ValueError:
        resolved = resolve_host(normalized)
        details = [classify_address(address) for address in resolved["addresses"]]
        return {
            "input": value.strip(),
            "kind": "Hostname",
            "canonical_name": resolved["canonical_name"],
            "addresses": details,
        }
    return {
        "input": value.strip(),
        "kind": "IP address",
        "canonical_name": normalized,
        "addresses": [classify_address(str(parsed))],
    }


def _platform_family() -> str:
    system = platform.system().lower()
    if system == "windows":
        return "windows"
    if system == "darwin":
        return "mac"
    if system == "linux":
        return "linux"
    return system


def _run_command(arguments: List[str], timeout: int) -> Tuple[str, int, float]:
    """Run a fixed diagnostic command without a shell and enforce a timeout."""
    started = time.monotonic()
    try:
        completed = subprocess.run(
            arguments,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            shell=False,
        )
    except FileNotFoundError as exc:
        raise DiagnosticError(
            f"Required system command '{arguments[0]}' was not found. "
            "Install the operating system's network utilities and try again."
        ) from exc
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or ""
        stderr = exc.stderr or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", errors="replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", errors="replace")
        result = "\n".join(part for part in (stdout, stderr) if part).strip()
        raise DiagnosticError(
            f"The command exceeded its {timeout}-second time limit."
            + (f"\n\nPartial output:\n{result}" if result else "")
        ) from exc
    elapsed_ms = round((time.monotonic() - started) * 1000, 2)
    output = "\n".join(
        part.strip() for part in (completed.stdout, completed.stderr) if part and part.strip()
    )
    return output, completed.returncode, elapsed_ms


def ping_host(value: str, count: int = 4) -> Dict[str, Any]:
    """Run a bounded OS ping and parse common packet/time statistics."""
    host = validate_host(value)
    if not 1 <= count <= 4:
        raise DiagnosticError("Ping count must be between 1 and 4.")
    family = _platform_family()
    if family == "windows":
        arguments = ["ping", "-n", str(count), "-w", "2000", host]
    elif family == "mac":
        arguments = ["ping", "-c", str(count), "-W", "2000", host]
    elif family == "linux":
        arguments = ["ping", "-c", str(count), "-W", "2", host]
    else:
        raise DiagnosticError(f"Ping is not configured for {platform.system()}.")

    output, return_code, elapsed_ms = _run_command(arguments, timeout=12)
    transmitted = count
    received: Optional[int] = None
    loss: Optional[float] = None
    packet_match = re.search(
        r"(?P<tx>\d+)\s+packets?\s+transmitted[,;]\s*(?P<rx>\d+)\s+"
        r"(?:packets?\s+)?received",
        output,
        re.IGNORECASE,
    )
    windows_match = re.search(
        r"Sent\s*=\s*(?P<tx>\d+).*?Received\s*=\s*(?P<rx>\d+).*?Lost\s*=\s*(?P<lost>\d+)",
        output,
        re.IGNORECASE | re.DOTALL,
    )
    if packet_match:
        transmitted, received = int(packet_match.group("tx")), int(packet_match.group("rx"))
    elif windows_match:
        transmitted = int(windows_match.group("tx"))
        received = int(windows_match.group("rx"))
    if received is not None and transmitted:
        loss = round((transmitted - received) * 100.0 / transmitted, 1)

    times = re.findall(r"time[=<]\s*(\d+(?:\.\d+)?)\s*ms", output, re.IGNORECASE)
    average_ms = round(sum(float(item) for item in times) / len(times), 2) if times else None
    reachable = return_code == 0 and (received is None or received > 0)
    return {
        "host": host,
        "reachable": reachable,
        "status": "Reachable" if reachable else "No replies received",
        "transmitted": transmitted,
        "received": received,
        "packet_loss_percent": loss,
        "average_response_ms": average_ms,
        "elapsed_ms": elapsed_ms,
        "command": arguments,
        "output": output or "The ping command returned no output.",
    }


def _parse_traceroute_hops(output: str) -> List[Dict[str, Any]]:
    hops = []
    for line in output.splitlines():
        match = re.match(r"^\s*(\d+)\s+(.*)$", line)
        if not match:
            continue
        number, details = int(match.group(1)), match.group(2).strip()
        if number > 64:
            continue
        if details == "*" or details.startswith("* "):
            status, response = "Timed out", details
        else:
            times = re.findall(r"(\d+(?:\.\d+)?)\s*ms", details, re.IGNORECASE)
            status = "Response received" if times else "No response"
            response = details
        hops.append(
            {
                "hop": number,
                "status": status,
                "response_times_ms": [float(value) for value in re.findall(
                    r"(\d+(?:\.\d+)?)\s*ms", details, re.IGNORECASE
                )],
                "details": response,
            }
        )
    return hops


def traceroute_host(value: str, max_hops: int = 12) -> Dict[str, Any]:
    """Run a bounded traceroute/tracert and return actual command output."""
    host = validate_host(value)
    if not 1 <= max_hops <= 16:
        raise DiagnosticError("Maximum hops must be between 1 and 16.")
    family = _platform_family()
    if family == "windows":
        arguments = ["tracert", "-d", "-h", str(max_hops), "-w", "1000", host]
    elif family in ("mac", "linux"):
        arguments = ["traceroute", "-n", "-m", str(max_hops), "-w", "1", "-q", "1", host]
    else:
        raise DiagnosticError(f"Traceroute is not configured for {platform.system()}.")
    output, return_code, elapsed_ms = _run_command(arguments, timeout=MAX_DIAGNOSTIC_SECONDS)
    hops = _parse_traceroute_hops(output)
    return {
        "host": host,
        "completed": return_code == 0,
        "hop_count": len(hops),
        "hops": hops,
        "elapsed_ms": elapsed_ms,
        "command": arguments,
        "output": output or "The traceroute command returned no output.",
    }


def subnet_calculation(address: str, mask: Optional[str] = None) -> Dict[str, Any]:
    """Calculate IPv4 subnet properties from an address and optional mask."""
    if not isinstance(address, str) or not address.strip() or len(address.strip()) > 64:
        raise DiagnosticError("Enter an IPv4 address with an optional CIDR prefix.")
    host_address = address.strip()
    if ":" in host_address:
        raise DiagnosticError("The subnet calculator currently accepts IPv4 networks only.")
    if mask is not None and (not isinstance(mask, str) or len(mask.strip()) > 32):
        raise DiagnosticError("Enter a valid subnet mask or prefix.")
    if "/" in host_address:
        if mask and mask.strip():
            raise DiagnosticError("Enter the subnet mask in the address or mask field, not both.")
        network_text = host_address
    elif mask and mask.strip():
        network_text = f"{host_address}/{mask.strip()}"
    else:
        raise DiagnosticError("Enter a CIDR prefix or subnet mask.")
    try:
        network = ipaddress.ip_network(network_text, strict=False)
    except ValueError as exc:
        raise DiagnosticError(f"Invalid IPv4 address, subnet mask, or prefix: {exc}") from exc
    if network.version != 4:
        raise DiagnosticError("The subnet calculator currently accepts IPv4 networks only.")

    if network.prefixlen <= 30:
        first_host = str(network.network_address + 1)
        last_host = str(network.broadcast_address - 1)
        usable_hosts = network.num_addresses - 2
    elif network.prefixlen == 31:
        first_host = str(network.network_address)
        last_host = str(network.broadcast_address)
        usable_hosts = 2
    else:
        first_host = str(network.network_address)
        last_host = str(network.network_address)
        usable_hosts = 1
    return {
        "input": host_address,
        "network_address": str(network.network_address),
        "broadcast_address": str(network.broadcast_address),
        "subnet_mask": str(network.netmask),
        "wildcard_mask": str(network.hostmask),
        "first_usable_host": first_host,
        "last_usable_host": last_host,
        "total_addresses": network.num_addresses,
        "usable_host_count": usable_hosts,
        "prefix": f"/{network.prefixlen}",
        "network": str(network),
    }


def tcp_connection_test(value: str, port: Any, timeout: float = 3.0) -> Dict[str, Any]:
    """Attempt one bounded TCP connection to one user-selected port."""
    host = validate_host(value)
    if isinstance(port, bool):
        raise DiagnosticError("Enter a TCP port from 1 to 65535.")
    try:
        port_number = int(port)
    except (TypeError, ValueError) as exc:
        raise DiagnosticError("Enter a TCP port from 1 to 65535.") from exc
    if not 1 <= port_number <= 65535:
        raise DiagnosticError("Enter a TCP port from 1 to 65535.")
    started = time.monotonic()
    try:
        with socket.create_connection((host, port_number), timeout=timeout) as connection:
            elapsed_ms = round((time.monotonic() - started) * 1000, 2)
            peer = connection.getpeername()
            return {
                "host": host,
                "port": port_number,
                "connected": True,
                "status": "Connection succeeded",
                "response_time_ms": elapsed_ms,
                "peer_address": str(peer[0]),
                "message": f"TCP connection to {host}:{port_number} succeeded.",
            }
    except socket.timeout:
        elapsed_ms = round((time.monotonic() - started) * 1000, 2)
        return {
            "host": host,
            "port": port_number,
            "connected": False,
            "status": "Connection timed out",
            "response_time_ms": elapsed_ms,
            "peer_address": None,
            "message": f"The connection attempt to {host}:{port_number} timed out.",
        }
    except OSError as exc:
        elapsed_ms = round((time.monotonic() - started) * 1000, 2)
        return {
            "host": host,
            "port": port_number,
            "connected": False,
            "status": "Connection failed",
            "response_time_ms": elapsed_ms,
            "peer_address": None,
            "message": str(exc),
        }


def local_network_info() -> Dict[str, Any]:
    """Read local host addresses without sending diagnostic traffic."""
    hostname = socket.gethostname()
    ipv4, ipv6 = [], []
    try:
        for family, _socktype, _protocol, _canonname, sockaddr in socket.getaddrinfo(
            hostname, None, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM
        ):
            address = sockaddr[0].split("%", 1)[0]
            values = ipv4 if family == socket.AF_INET else ipv6
            if address not in values and not ipaddress.ip_address(address).is_loopback:
                values.append(address)
    except (socket.gaierror, OSError):
        pass
    return {
        "hostname": hostname,
        "ipv4": ipv4,
        "ipv6": ipv6,
        "platform": platform.system(),
        "checked_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }

