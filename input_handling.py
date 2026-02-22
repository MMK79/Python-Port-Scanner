import ipaddress
import logging
import socket

from validators import is_valid_ip, is_valid_url, parse_url

logger = logging.getLogger(__name__)


def get_hosts_names_from_input() -> tuple[set[str], set[str]]:
    logging.info("Capturing input started.")
    print("To stop the Process press ctrl+c")
    host_names = set()
    host_ips = set()
    try:
        while True:
            host = input("Enter a host to scan: \n")
            logging.info(f"Captured {host}")
            if is_valid_url(host):
                parsed_url = parse_url(host)
                if parsed_url is not None:
                    host_names.add(parsed_url)
            elif is_valid_ip(host):
                host_ips.add(host)
            else:
                host_names.add(host)
    except KeyboardInterrupt:
        logging.info("Capturing input finished.")
        logging.info(f"Number of captured hosts within session {len(host_names)}")
    return host_names, host_ips


def process_host_names(host_names: set[str], host_ips: set[str]) -> dict[str, str]:
    logging.info("Processing input started.")
    hosts = dict()
    for host_name in host_names:
        try:
            host_ip = socket.gethostbyname(host_name)
            host_ip = ipaddress.ip_address(host_ip)
            host_ip = str(host_ip)
            hosts[host_ip] = host_name
        except socket.gaierror:
            logging.info(f"{host_name} cannot be resolved.")

    for host_ip in host_ips:
        if host_ip not in hosts:
            try:
                host_ip = ipaddress.ip_address(host_ip)
                host_ip = str(host_ip)
                host_name = socket.gethostbyaddr(host_ip)
                hosts[host_ip] = host_name
            except socket.herror:
                logging.info(f"{host_ip} reverse DNS cannot be resolved.")

    logging.info(
        f"Processing of {len(host_ips) + len(host_names)} Finished: {len(hosts)} Processed data."
    )
    return hosts


def get_hosts() -> dict[str, str]:
    host_names, host_ips = get_hosts_names_from_input()
    hosts = process_host_names(host_names, host_ips)
    return hosts


if __name__ == "__main__":
    pass
