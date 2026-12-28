# TCP Port Scanner

![CI](https://github.com/harsh-bhadriraju/tcp-port-scanner/actions/workflows/ci.yml/badge.svg)

**Category:** Network Security

A multithreaded TCP port scanner that finds open ports, identifies services from their banners and saves JSON or CSV reports.

## Problem

Before a system can be secured, you need to know which services it exposes. Forgotten open ports are a common way in.

## Objectives

- Find open, closed and filtered TCP ports
- Identify services by what they say, not only by port number
- Make scanning a public address without permission hard to do by accident

## Key features

- Port lists and ranges, such as `22,80,8000-8010`
- Banner reading with control characters removed
- Configurable timeout and number of parallel connections
- JSON and CSV reports
- Public addresses are refused unless you add `--authorized`

## Technologies

Python 3.10 or newer, standard library only. Checked with `unittest`, Ruff and GitHub Actions.

## Architecture

```mermaid
flowchart LR
  A[Command line] --> B[Check input and permission]
  B --> C[Thread pool]
  C --> D[TCP connect]
  D --> E[Banner and service]
  E --> F[Table, JSON or CSV]
```

## Installation

```
git clone https://github.com/harsh-bhadriraju/tcp-port-scanner.git
cd tcp-port-scanner
python -m venv .venv
source .venv/bin/activate
pip install .
```

On Windows, activate with `.venv\Scripts\activate`.

## Usage

Scan your own computer:

```
portscan 127.0.0.1 -p 1-1024
```

Read banners and save a report:

```
portscan 192.168.1.10 -p 22,80,443 --banner --output report.json
```

Run `portscan --help` for every option.

## Sample output

A scan of three small test servers on one computer:

```
Scanning 127.0.0.1 (127.0.0.1), 302 port(s)

PORT    SERVICE       BANNER
2121    ftp           220 Lab FTP ready
2222    ssh           SSH-2.0-LabServer_1.0
8080    http          HTTP/1.0 200 OK

299 closed, 3 open in 1.06s
```

## Security considerations

- Uses normal TCP connections, so scanned systems will usually log them.
- Banners are untrusted text. Control characters are removed before printing, and CSV cells are protected against formula injection.
- No exploit or login attempt is ever made. With `--banner`, one `HEAD` request is sent to services that stay silent.

## Known limitations

- TCP only, no UDP
- No operating system detection
- `filtered` means no answer arrived in time, which can also be a slow network
- Service names are a guess when no banner is available

## Future improvements

- Scan several hosts from a file
- Compare two reports to find newly opened ports

## Tests

```
python -m unittest discover tests
```

## Interview preparation

A beginner-friendly explanation of the code is in [INTERVIEW_PREPARATION.md](INTERVIEW_PREPARATION.md).

## Ethical and legal notice

For education, defense and authorized testing only. Use it only on systems, networks and data that
you own or have written permission to test. Unauthorized testing can be illegal.

## License

[MIT](LICENSE)
