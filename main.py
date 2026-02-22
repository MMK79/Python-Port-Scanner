import asyncio
import logging
import subprocess
from pathlib import Path

import pyfiglet

from input_handling import get_hosts
from scanner import full_scan_hosts
from http_collector import fetch_urls
from save_result import save_scan_results

LOG_PATH = Path("logs")
LOG_PATH.mkdir(parents=True, exist_ok=True)

logger = logging.getLogger(__name__)
logging.basicConfig(
    filename="./logs/port_scanner.log",
    level=logging.INFO,
    format="%(asctime)s | %(name)s | %(levelname)s | %(message)s",
)

if __name__ == "__main__":
    subprocess.call("clear", shell=True)
    ascii_baner = pyfiglet.figlet_format("PORT SCANNER")
    print(ascii_baner)

    hosts: dict[str, str] = get_hosts()  # { ip: hostname }

    ports = [80, 443]
    scan_results: dict[str, dict] = asyncio.run(
        full_scan_hosts(list(hosts.keys()), ports)
    )

    urls: list[str] = []

    for host_ip, result in scan_results.items():
        hostname = hosts.get(host_ip)
        tcp_surface: dict[int, bool] = result.get("tcp_surface", {})

        if tcp_surface.get(80):
            urls.append(f"http://{hostname}")

        if tcp_surface.get(443):
            urls.append(f"https://{hostname}")

    logger.info(f"HTTP targets derived from open ports: {urls}")

    http_results: list[dict] = asyncio.run(fetch_urls(urls)) if urls else []

    asyncio.run(save_scan_results(hosts, scan_results, http_results))
