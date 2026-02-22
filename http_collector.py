import asyncio
import aiohttp
import logging
from bs4 import BeautifulSoup

from validators import parse_generator_meta

logger = logging.getLogger(__name__)

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "X-XSS-Protection",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Embedder-Policy",
    "Cross-Origin-Resource-Policy",
]


def extract_tls_info(response: aiohttp.ClientResponse) -> dict | None:
    logging.info("Started tsl extraction info")
    try:
        ssl_obj = response.connection.transport.get_extra_info("ssl_object")
        if not ssl_obj:
            return None

        cert = ssl_obj.getpeercert()

        logging.info("Finished tsl extraction info")
        return {
            "tls_version": ssl_obj.version(),
            "cipher": ssl_obj.cipher(),
            "subject": dict(x[0] for x in cert.get("subject", [])),
            "issuer": dict(x[0] for x in cert.get("issuer", [])),
            "not_before": cert.get("notBefore"),
            "not_after": cert.get("notAfter"),
        }
    except Exception:
        logging.info("Finished tsl extraction info")
        return None


async def fetch_url(
    session: aiohttp.ClientSession, url: str, semaphore: asyncio.Semaphore
) -> dict:
    async with semaphore:
        logging.info(f"Starting fetching {url}")
        async with session.get(url) as response:
            html = await response.text()
            logging.info(f"Got html of {url}")
            redirects = []
            if response.history:
                logging.info(f"{url} redirected")
                for r in response.history:
                    logging.info(f"{url} redirected from {r.url}")
                    redirects.append(str(r.url))

            logging.info(f"Parsing html of {url}")
            soup = BeautifulSoup(html, "html.parser")
            title = (
                soup.title.string.strip() if soup.title and soup.title.string else None
            )
            cms = soup.find("meta", attrs={"name": "generator"})
            cms = parse_generator_meta(soup)
            logging.info(f"Finished parsing html of {url}")
            logging.info(f"Finished fetching {url}")

            security_headers = {
                h: response.headers.get(h)
                for h in SECURITY_HEADERS
                if h in response.headers
            }

            tls_info = extract_tls_info(response)

            return {
                "url": str(response.url),
                "status": response.status,
                "headers": dict(response.headers),
                "server": response.headers.get("Server"),
                "redirect_chains": redirects,
                "title": title,
                "cms": cms,
                "security_headers": security_headers,
                "tls": tls_info,
            }


async def fetch_urls(urls: list[str], limit: int = 5) -> list[dict]:
    logging.info(f"Started fetching {len(urls)} urls")

    semaphore = asyncio.Semaphore(limit)
    async with aiohttp.ClientSession() as session:
        results = await asyncio.gather(
            *(fetch_url(session, u, semaphore) for u in urls)
        )

    logging.info(f"Finished fetching {len(urls)} urls")
    return results


async def main():
    from pprint import pprint

    urls = [
        "https://digikala.com",
        "https://digimoviez.com",
        # "https://github.com",
    ]
    results = await fetch_urls(urls)
    pprint(results)


if __name__ == "__main__":
    asyncio.run(main())
