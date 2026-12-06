# port-scanner

![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)

A fast TCP port scanner built with Python sockets and threading. Scan any host for open ports and identify the service running on each one.

## Features

- Multi-threaded scanning (100 workers) for fast results
- Scan common ports by default, a custom range (`1-100`), or a list (`80,443,8080`)
- Automatic service-name lookup for open ports (HTTP, SSH, MySQL, etc.)
- Hostname resolution with clear error handling
- No external libraries required

## How to run

Requires Python 3.10 or newer. Only scan hosts you own or have permission to test.

```
git clone https://github.com/shabdvyas/port-scanner.git
cd port-scanner
python port_scanner.py 127.0.0.1
python port_scanner.py 127.0.0.1 1-100
```

## Author

Shabd Vyas — AI Engineer

- Website: https://shabdvyas.in
- LinkedIn: https://www.linkedin.com/in/shabdvyas
