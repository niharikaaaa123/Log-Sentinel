# Log Sentinel

A Python tool that reads SSH and web server logs and reports signs of attack.

## Detects
| Rule | Severity |
|---|---|
| Successful login after brute force | Critical |
| SSH brute force (5 failures in 60s) | High |
| SQL injection, XSS, path traversal attempts | Medium |

## Run
Needs Python 3.9+, no external packages.

    python -m sentinel --ssh samples/auth.log --web samples/access.log --report report.html
    python -m unittest -v

With Docker:

    docker build -t log-sentinel .
    docker run --rm log-sentinel

## How it works
Regular expressions parse each line. A sliding time window counts failed logins per IP.
Web paths are URL-decoded before signature matching. Report values are HTML-escaped,
so attack strings in logs cannot run in the browser.

## Limitations
- Signature matching misses obfuscated attacks and can raise false positives.
- Reads only password logins in syslog format, and logs within one calendar year.
- Analyses files after the fact; it does not monitor live or block traffic.

Sample logs are made up and use documentation IP addresses.
