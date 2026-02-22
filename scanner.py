import nmap
import time
import logging
import asyncio

from validators import parse_nmap_result

logger = logging.getLogger(__name__)

# DEEP_SCAN_ARGS = " ".join(
#     [
#         "-sT",  # tcp connect scan
#         "--version-intensity 7",  # 0-9, higher = more probes; 7 is thorough without being exhaustive
#         "-sC",  # default scripts (grabs banners, detects common vulns, auth info)
#         "--osscan-guess",  # guess OS even if not 100% confident
#         "-Pn",  # skip host discovery
#         "-n",  # no DNS resolution
#         "--open",  # only report open ports in output
#     ]
# )


# Need root access
DEEP_SCAN_ARGS = " ".join(
    [
        "-sS",
        "-A",
        "-sV",
        "--version-all",
        "-T4",
        "-Pn",
        "--open",
    ]
)

TCP_PORTS = [
    80,
    23,
    443,
    21,
    22,
    25,
    3389,
    110,
    445,
    139,
    143,
    53,
    135,
    3306,
    8080,
    1723,
    11,
    995,
    993,
    5900,
]
UDP_PORTS = [
    631,
    161,
    137,
    123,
    138,
    1434,
    445,
    135,
    67,
    53,
    139,
    500,
    68,
    520,
    1900,
    4500,
    514,
    49152,
    162,
    69,
]


async def async_tcp_port_scanner(host_ip: str, port: int, timeout: float = 2.0) -> bool:
    """Asynchronous TCP port scanner"""
    is_open = False
    error = None

    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host_ip, port),
            timeout=timeout,
        )
        writer.close()
        await writer.wait_closed()
        is_open = True

    except asyncio.TimeoutError:
        error = "timeout"

    except OSError as e:
        error = f"os_error: {e}"

    finally:
        if is_open:
            logging.info(f"{host_ip}:{port} OPEN")
        else:
            logging.warning(
                f"{host_ip}:{port} CLOSED" + (f" reason={error}" if error else "")
            )

    return is_open


async def async_udp_port_scanner(host_ip: str, port: int, timeout: float = 2.0) -> str:
    state = "open|filtered"
    transport = None
    loop = asyncio.get_running_loop()

    try:
        future = loop.create_future()

        class ResponseProtocol(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                if not future.done():
                    future.set_result("open")

            def error_received(self, exc):
                if not future.done():
                    future.set_result("closed")

            def connection_lost(self, exc):
                if not future.done():
                    future.set_result("open|filtered")

        # Single transport — create, send, listen all on the same socket
        transport, _ = await loop.create_datagram_endpoint(
            lambda: ResponseProtocol(), remote_addr=(host_ip, port)
        )
        transport.sendto(b"")

        try:
            state = await asyncio.wait_for(asyncio.shield(future), timeout)
        except asyncio.TimeoutError:
            state = "open|filtered"

    except OSError as e:
        if e.errno == 49:
            logging.error(f"UDP local resource error {host_ip}:{port} — {e}")
            state = "open|filtered"
        else:
            state = "closed"

    finally:
        if transport and not transport.is_closing():
            transport.close()

    logging.info(f"UDP {host_ip}:{port} -> {state}")
    return state


async def async_nmap_scan(
    host: str,
    ports: list[int],
    arguments: str = DEEP_SCAN_ARGS,
    timeout: float | None = None,
) -> dict:
    """
    Async wrapper around synchronous python-nmap PortScanner.
    """
    logging.info(f"Started NMAP scan {host} ports={ports}")
    loop = asyncio.get_running_loop()

    def blocking_scan():
        scanner = nmap.PortScanner()
        scanner.scan(
            hosts=host,
            ports=",".join(map(str, ports)),
            arguments=arguments,
        )
        return scanner

    try:
        scanner = await asyncio.wait_for(
            loop.run_in_executor(None, blocking_scan),
            timeout=timeout,
        )
        logging.info(f"Finished NMAP scan {host} ports={ports}")
        return scanner[host] if host in scanner.all_hosts() else {}

    except asyncio.TimeoutError:
        logging.error(f"Nmap scan timeout for {host}")
        return {}


async def full_scan_host(host: str, ports: list[int] | None = None):
    logging.info(f"Full scan start on {host}")

    if ports is None:
        tcp_task = scan_tcp_ports(host, TCP_PORTS)
        udp_task = scan_udp_ports(host, UDP_PORTS)
    else:
        tcp_task = scan_tcp_ports(host, ports)
        udp_task = scan_udp_ports(host, ports)

    tcp_results, udp_results = await asyncio.gather(
        tcp_task,
        udp_task,
    )

    tcp_open = [p for p, open_ in tcp_results.items() if open_]

    udp_candidates = [
        p for p, state in udp_results.items() if state in ("open", "open|filtered")
    ]

    candidate_ports = sorted(set(tcp_open + udp_candidates))

    logging.info(
        f"{host} surface scan complete "
        f"tcp_open={tcp_open} udp_candidates={udp_candidates}"
    )

    detailed = {}

    if candidate_ports:
        logging.info(f"{host} running detailed scan on {candidate_ports}")
        detailed = parse_nmap_result(await async_nmap_scan(host, candidate_ports))

    else:
        logging.info(f"{host} no open ports found — skipping detailed scan")

    return {
        "host": host,
        "tcp_surface": tcp_results,
        "udp_surface": udp_results,
        "deep_scan": detailed,
    }


async def scan_tcp_ports(host_ip: str, ports: list[int], limit: int = 20) -> dict:
    logging.info(f"TCP port scanning on {host_ip}")
    total_start = time.perf_counter()

    semaphore = asyncio.Semaphore(limit)

    async def sem_scanner(port):
        async with semaphore:
            return await async_tcp_port_scanner(host_ip, port)

    tasks = [sem_scanner(port) for port in ports]
    results = await asyncio.gather(*tasks)

    total_elapsed = (time.perf_counter() - total_start) * 1000

    logging.info(
        f"TCP scan on {host_ip} completed: {len(ports)} ports scanned in {total_elapsed:.2f} ms"
    )

    return dict(zip(ports, results))


async def scan_udp_ports(host_ip: str, ports: list[int], limit: int = 10) -> dict:
    logging.info(f"UDP port scanning on {host_ip}")
    total_start = time.perf_counter()
    semaphore = asyncio.Semaphore(limit)

    async def scan(port):
        async with semaphore:
            return await async_udp_port_scanner(host_ip, port)

    tasks = [scan(p) for p in ports]
    results = await asyncio.gather(*tasks)

    total_elapsed = (time.perf_counter() - total_start) * 1000

    logging.info(
        f"UDP SCAN COMPLETE: {len(ports)} ports scanned in {total_elapsed:.2f} ms"
    )

    return dict(zip(ports, results))


async def full_scan_hosts(
    hosts: list[str],
    ports: list[int] | None = None,
    limit: int = 3,
) -> dict:
    semaphore = asyncio.Semaphore(limit)

    async def sem_task(host):
        async with semaphore:
            return host, await full_scan_host(host, ports)

    results = await asyncio.gather(*(sem_task(h) for h in hosts))
    return dict(results)


if __name__ == "__main__":
    pass
