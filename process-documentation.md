# Process Documentation — Hiring Challenge

## 1\. Initial Review

- Reviewed all links and requirements provided in the task description.
- Identified the main components required: input handling, scanning, data collection, storage, and orchestration.

---

## 2\. Technology Comfort Zone

### Programming

- **Python** as the primary language.
- HTTP requests:
    - `aiohttp` or `httpx`
- Asynchronous execution:
    - `asyncio`
- Database access via ORM:
    - SQLAlchemy

### Databases (familiar options)

- SQLite — lightweight relational database
- PostgreSQL — full relational database
- Neo4j — graph database

### General Engineering Practices

- Logging
- Unit testing (if time permits)

---

## 3\. Input Handling

### Goal

Normalize user input into a structured and validated format.

### Supported Inputs

- **IP addresses**
    - Format: `xxx.xxx.xxx.xxx`
    - Validation using `ipaddress` library
- **Domains / URLs**
    - Examples:
        - `www.example.com`
        - `example.com`
        - `http://example.com`
        - `https://www.example.com`
    - Validation:
        - Regex to validate URL format
        - `urllib.parse` for parsing

### File Input

- Read targets from a `.txt` file.
- Initially implemented strict file validation using `pathlib`:
    - `Path.exists()`
    - `Path.is_file()`
    - Extension checks
- Later removed most validation because the input file was already well-structured and clean.

---

## 4\. Port Scanner

### Understanding Ports

- **Well-known ports (0–1023)**
    - 80 (HTTP) — required
    - 443 (HTTPS) — required
- **Registered ports (1024–49151)**

### System Tools Reviewed

- `netstat`
- `ifconfig`

### Scanning Strategy

#### Socket-Based Detection

- `socket.connect()` / `socket.connect_ex()`
    - `connect_ex()` preferred because it avoids exception overhead.
- Fast but limited detail.

#### Hybrid Approach

1. Use sockets to quickly detect open ports.
2. Use Nmap to collect detailed information.

This balances speed and depth.

#### UDP Detection

- `socket.bind()` to help determine UDP behavior.
- Currently using an empty payload (may reduce accuracy).
- Future improvement: protocol-specific payloads.

---

### Asynchronous Implementation

- Goal: improve scanning speed.
- Evaluated threading vs asyncio.
    - Asyncio chosen for scalability despite higher implementation complexity.
- Used `asyncio.open_connection()` for TCP.

---

### Nmap Integration Challenges

- `PortScannerAsync` uses multiprocessing.
- Callback functions must be pickleable.
- Locally defined closures cannot be pickled.
- Solution: run Nmap calls inside plain asyncio workflow.

---

### Rate Limiting and Resource Constraints

- Initial concurrency:
    - TCP: 1000
    - UDP: 500
- Result: “too many open files” errors.
- Final configuration:
    - Semaphore = 50 for both TCP and UDP

Full scan concurrency:
Code
total\_connections = semaphore × (tcp + udp)

---

### Port Selection

Due to system and network limits, scanning restricted to common ports based on:
- Most popular TCP/UDP port lists
- Nmap documentation

---

### Scanner Module Structure

**Single-target functions**

- `async_tcp`
- `async_udp`
- `async_nmap`

**Multi-port wrappers**

- `scan_tcp_ports`
- `scan_udp_ports`
- `detailed_scan`
- `async_full_scans`

**Pipeline**

- `async_full_scan`
    1. TCP scan
    2. UDP scan
    3. Identify open ports
    4. Detailed Nmap scan

---

## 5\. HTTP Data Collector

### Objective

Collect structured HTTP and service metadata.

### Collected Data

- Response headers
    - Server type
    - Security headers (HSTS, CSP)
    - Content-Type
    - Cookies
- Status codes
- SSL/TLS certificate information (`ssl` module)
- Response latency
- Redirect chain
- HTML title and meta tags (optional)

---

### Technology Fingerprinting (Optional)

- HTML parsing with BeautifulSoup.
- Limitation:
    - Virtual hosting prevents reliable IP-only scanning.
    - Due to time constraints, only metadata and title extraction implemented.
    - WordPress CMS sometimes detectable via meta tags.

### Libraries Evaluated

- Wappalyzer
- BuiltWith
- WebTech

---

### Snapshot / Rendering (Optional)

- Selenium
- Playwright

---

## 6\. Data Storage

### Requirements

- Queryable storage
- Decoupled database layer
- Structured schema

### ORM

- SQLAlchemy

### Database Choice

Primary choice: SQLite
Reason: simplicity, lightweight, minimal setup.

Alternative considered: PostgreSQL (implemented)

- Strong relational modeling
- Full-text search with GIN indexes
- JSONB for flexible header storage
- High query performance

---

## 7\. Workflow Orchestration

Design for repeatable scanning:

1. Scan host
2. Collect HTTP data
3. Store results
4. Schedule periodic rescans (future improvement)

---

## 8\. API Layer

Possible future addition.  
Not required for current scope.

---

## 9\. Containerization

### Dockerfile

- Python base image
- Application runs automatically on container start

### Docker Compose

Planned services:

- Python scanning service
- Database container (if not SQLite file storage)

Using Docker for packaging and reproducible execution.
