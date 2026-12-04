# HTTP Security Headers Checker

A small, zero-dependency Python tool that checks a website for the HTTP
security response headers that matter, explains what each missing header
means, and gives the site a simple score out of 100.

Built for quick checks during web application security assessments and
for site owners who want a plain-language answer to "are my headers OK?"

## What it checks

- Content-Security-Policy (and whether script-src is weakened by
  unsafe-inline or unsafe-eval)
- Strict-Transport-Security, including a max-age under one year
- X-Content-Type-Options: nosniff
- Clickjacking protection (X-Frame-Options or CSP frame-ancestors)
- Referrer-Policy
- Permissions-Policy
- Cross-Origin-Opener-Policy
- Set-Cookie flags: Secure, HttpOnly and SameSite on every cookie
- Information disclosure via Server version strings and X-Powered-By

## Installation

There is nothing to install. Clone the repository and run the script
with Python 3.9 or newer:

```bash
git clone https://github.com/RahilSahu/http-security-headers-checker.git
cd http-security-headers-checker
```

The tool uses only the Python standard library, so there are no
third-party packages to add and no virtual environment to manage.

## Usage

```bash
python3 headers_check.py https://example.com
python3 headers_check.py example.com --json
```

Example output:

```text
URL:        https://example.com
Final URL:  https://example.com
Status:     200
Score:      44/100

[FAIL] Content-Security-Policy
       Missing. CSP is the main defence-in-depth control against XSS.
```

Exit code is 1 when any check fails, 0 when all pass, so it can be used
in scripts and CI.

## Requirements

Python 3.9 or newer. No packages to install.

## Tests

```bash
python3 -m unittest discover -s tests
```

## Responsible use

Only scan sites you own or are authorised to test. This tool sends a
single normal GET request, the same as a browser visiting the page.

## Options

```text
--json             print the report as JSON instead of plain text
--timeout SECONDS  request timeout in seconds
```

A bare hostname is accepted as well as a full URL: the tool adds the
scheme for you. Redirects are followed and the report names the final
URL, so a check against a site that redirects to a canonical host
still scores the page a visitor actually lands on.

## Output

Plain text by default: the final URL, the HTTP status, a score out
of 100, and one [PASS] or [FAIL] line per header with the reason, as
in the example above. With `--json`, the same report is printed as a
JSON object. The exit code is 1 when any check fails and 0 when all
pass.

## Project structure

```text
headers_check.py             the tool itself, one self-contained file
tests/test_headers_check.py  offline unit tests, run in CI on every push
CONTRIBUTING.md              how to propose a change
SECURITY.md                  how to report a security issue in this tool
LICENSE                      MIT license
```

## Development

The ground rules live in CONTRIBUTING.md: Python 3.9 or newer,
standard library only (pull requests must not add dependencies), all
tests passing, and new behaviour covered by new tests. The same test
command runs in GitHub Actions on every push and pull request through
`.github/workflows/tests.yml`, on Python 3.12. To report a security
issue in the tool itself, follow SECURITY.md instead of opening a
public issue.

## Author

Rahil Sahu, Penetration Tester and Application Security Engineer.

- GitHub: [@RahilSahu](https://github.com/RahilSahu)
- Portfolio: https://rahilsahu-portfolio.netlify.app

## License

MIT, see LICENSE.
