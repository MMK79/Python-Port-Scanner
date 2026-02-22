import logging
from datetime import datetime, timezone
from urllib.parse import urlparse
import asyncio

from sqlalchemy import select
from sqlalchemy.orm import selectinload

from database import AsyncSessionLocal
from models import Host, HTTPResponse, PortScan, ScanSession, TLSInfo

logger = logging.getLogger(__name__)


def _port_from_url(url: str) -> int:
    """Derive the port number from a URL, falling back to scheme defaults."""
    parsed = urlparse(url)
    if parsed.port:
        return parsed.port
    return 443 if parsed.scheme == "https" else 80


def _protocol_from_url(url: str) -> str:
    return urlparse(url).scheme


def _hostname_from_url(url: str) -> str | None:
    return urlparse(url).hostname


def _build_http_index(http_results: list[dict]) -> dict[str, list[dict]]:
    """
    Group HTTP results by the bare hostname so they can be matched
    against the hosts dict (which uses hostnames as values).

    Returns: { hostname: [result, ...] }
    """
    index: dict[str, list[dict]] = {}
    for result in http_results:
        hostname = _hostname_from_url(result.get("url", ""))
        if hostname:
            index.setdefault(hostname, []).append(result)
    return index


async def save_scan_results(
    hosts: dict[str, str],
    scan_results: dict[str, dict],
    http_results: list[dict],
) -> None:
    """
    Persist a complete scan session to the database.

    Args:
        hosts:        Mapping of IP → hostname from input_handling.
        scan_results: Per-host dict from full_scan_hosts:
                        { ip: { "host", "tcp_surface", "udp_surface", "deep_scan" } }
        http_results: Flat list of fetch_url dicts from fetch_urls.
    """
    http_index = _build_http_index(http_results)

    async with AsyncSessionLocal() as session:
        scan_session = ScanSession(started_at=datetime.now(timezone.utc))
        session.add(scan_session)
        await session.flush()
        logger.info(f"Created ScanSession id={scan_session.id}")

        for host_ip, host_data in scan_results.items():
            hostname = hosts.get(host_ip)

            host_obj = Host(
                scan_session_id=scan_session.id,
                ip_address=host_ip,
                hostname=hostname,
            )
            session.add(host_obj)
            await session.flush()
            logger.info(
                f"Created Host id={host_obj.id} ip={host_ip} hostname={hostname}"
            )

            tcp_surface: dict[int, bool] = host_data.get("tcp_surface", {})
            udp_surface: dict[int, str] = host_data.get("udp_surface", {})
            deep_scan: dict[str, dict] = host_data.get("deep_scan", {})

            for port, is_open in tcp_surface.items():
                proto = "tcp"
                deep_info = deep_scan.get(f"{proto}/{port}", {})
                session.add(
                    PortScan(
                        host_id=host_obj.id,
                        port=port,
                        protocol=proto,
                        is_open=is_open,
                        state=deep_info.get("state"),
                        service=deep_info.get("service"),
                        product=deep_info.get("product"),
                        version=deep_info.get("version"),
                        extrainfo=deep_info.get("extrainfo"),
                        cpe=deep_info.get("cpe"),
                        scanned_at=datetime.now(timezone.utc),
                    )
                )

            for port, state in udp_surface.items():
                proto = "udp"
                deep_info = deep_scan.get(f"{proto}/{port}", {})
                session.add(
                    PortScan(
                        host_id=host_obj.id,
                        port=port,
                        protocol=proto,
                        is_open=(state == "open"),
                        state=state,
                        service=deep_info.get("service"),
                        product=deep_info.get("product"),
                        version=deep_info.get("version"),
                        extrainfo=deep_info.get("extrainfo"),
                        cpe=deep_info.get("cpe"),
                        scanned_at=datetime.now(timezone.utc),
                    )
                )

            for h in http_index.get(hostname or "", []):
                url = h.get("url", "")
                http_obj = HTTPResponse(
                    host_id=host_obj.id,
                    url=url,
                    port=_port_from_url(url),
                    protocol=_protocol_from_url(url),
                    status_code=h.get("status"),
                    server_header=h.get("server"),
                    title=h.get("title"),
                    cms=h.get("cms"),
                    headers=h.get("headers"),
                    security_headers=h.get("security_headers"),
                    redirect_chain=h.get("redirect_chains"),
                    response_time_ms=h.get("response_time_ms"),
                )
                session.add(http_obj)

                tls = h.get("tls")
                if tls:
                    cipher = tls.get("cipher")
                    session.add(
                        TLSInfo(
                            http_response=http_obj,
                            tls_version=tls.get("tls_version"),
                            cipher=list(cipher) if cipher else None,
                            subject=tls.get("subject"),
                            issuer=tls.get("issuer"),
                            not_before=tls.get("not_before"),
                            not_after=tls.get("not_after"),
                        )
                    )

        scan_session.finished_at = datetime.now(timezone.utc)
        await session.commit()
        logger.info(f"ScanSession id={scan_session.id} committed successfully.")


async def query_http_200() -> None:
    async with AsyncSessionLocal() as session:
        result = await session.execute(
            select(HTTPResponse)
            .options(selectinload(HTTPResponse.host))
            .where(HTTPResponse.status_code == 200)
        )
        for row in result.scalars().all():
            print(row.url, row.host.ip_address)


if __name__ == "__main__":
    asyncio.run(query_http_200())
