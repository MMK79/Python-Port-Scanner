import re
from urllib.parse import urlparse
import ipaddress
import logging


logger = logging.getLogger(__name__)

URL_PATTERN = re.compile(
    r"^(?:https?://)?"  # Optional http:// or https://
    r"(?:"
    r"(?:[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.)+[A-Z]{2,6}\.?|"  # domain
    r"localhost|"  # localhost
    r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"  # IP address
    r")"
    r"(?::\d+)?"  # optional port
    r"(?:/?|[/?]\S+)?$",  # optional path
    re.IGNORECASE,
)

SERVICE_VERSION = re.compile(r"(.+?)(?:\s+v?([0-9][\w.\-]*))?$")


def is_valid_url(text: str) -> bool:
    """Check if text is a valid URL"""
    logger.info(f"Check if the {text} is a valid URL")
    result = bool(URL_PATTERN.match(text))
    logger.info(f"'{text}' is {'a valid' if result else 'an invalid'} URL/hostname")
    return result


def is_valid_ip(text: str) -> bool:
    logger.info(f"Check if the {text} is a valid IP")
    try:
        ipaddress.ip_address(text)
        logger.info(f"{text} is a valid IP")
        return True
    except ValueError:
        logger.info(f"{text} is an invalid IP")
        return False


def parse_url(url: str) -> str | None:
    """Extract host name form a url"""
    logger.info(f"Started parsing {url}")
    parsed_url = urlparse(url)
    if parsed_url.netloc == "":
        parsed_url = parsed_url.path
    else:
        parsed_url = parsed_url.hostname

    logger.info(f"Parsed URL is {parsed_url}")
    return parsed_url


def parse_nmap_result(nmap_host_data: dict) -> dict:
    """Flatten nmap result into a usable per-port dict."""
    parsed = {}
    for proto in ("tcp", "udp"):
        if proto not in nmap_host_data:
            continue
        for port, info in nmap_host_data[proto].items():
            parsed[f"{proto}/{port}"] = {
                "state": info.get("state"),
                "service": info.get("name"),
                "product": info.get("product"),
                "version": info.get("version"),
                "extrainfo": info.get("extrainfo"),
                "cpe": info.get("cpe"),
            }
    return parsed


def parse_generator_meta(soup):
    tag = soup.find("meta", attrs={"name": "generator"})
    if not tag:
        return None

    content = tag.get("content", "").strip()
    if not content:
        return None

    match = re.match(SERVICE_VERSION, content)

    if not match:
        return {"raw": content}

    return {
        "service": match.group(1).strip(),
        "version": match.group(2),
        "raw": content,
    }


def validate_port_range(start: int, end: int) -> bool:
    """Validate port range"""
    return 0 <= start <= end <= 65535


if __name__ == "__main__":
    pass
