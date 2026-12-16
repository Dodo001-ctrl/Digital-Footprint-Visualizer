# Digital Footprint Visualizer

A Python command-line OSINT learning project that checks a small set of public digital-footprint signals for an email address or username, then creates a structured report and a chart.

> **Use responsibly:** Run scans only against your own accounts or targets for which you have explicit permission. Do not use this tool for harassment, account enumeration at scale, profiling people without consent, or other unauthorised activity.

## Features

- **XposedOrNot:** checks whether an email address appears in known breach records using its public email-check API. The endpoint does not require an API key.
- **GitHub:** verifies a public username through the GitHub REST API and returns basic profile information.
- **Reddit:** attempts to verify a public user profile through its profile JSON endpoint. Reddit may block or limit automated requests; such cases are reported as unavailable, not as a negative result.
- **Exposure indicator:** a transparent, bounded heuristic based on confirmed findings. It is not a probability or formal risk assessment.
- **Reports:** JSON report, readable text summary, and PNG chart.
- **Coverage-aware results:** distinguishes confirmed findings, no public result, skipped checks, and service/API errors.
- **Tests and CI:** standard-library `unittest` tests and a GitHub Actions workflow.

## Requirements

- Python 3.10 or later
- Internet connection for live lookups
- No API key is required for the XposedOrNot public email-check endpoint or GitHub profile lookups

## Setup (Windows PowerShell)

```powershell
git clone https://github.com/YOUR_GITHUB_USERNAME/Digital-Footprint-Visualizer.git
cd Digital-Footprint-Visualizer
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install --upgrade pip
py -m pip install -r requirements.txt
```

If PowerShell blocks activation, use this for the current terminal session only:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

## Usage

Every scan requires an explicit authorisation acknowledgement via `--consent`.

### Check a username

```powershell
py main.py octocat --consent
```

This checks the supplied username against the supported public GitHub and Reddit profile endpoints. It does not perform a global name search.

### Check an email address for known breaches

```powershell
py main.py your-email@example.com --consent
```

The application sends the email address to XposedOrNot's public email-check endpoint over HTTPS. No API key is required for this endpoint. Only scan an address you own or are explicitly authorised to check.

### Optional arguments

```powershell
py main.py octocat --consent --output-dir reports --timeout 12 --no-chart
```

Generated reports are written to `output/` by default. These files can contain personal information, so they are excluded from version control.

## XposedOrNot API limits and data handling

The free public API is intended for personal and low-volume use. XposedOrNot currently documents these limits for `GET /v1/check-email/{email}` per source IP:

- 2 requests per second
- 25 requests per hour
- 100 requests per day

HTTP `429` is reported as a rate-limit error. The application does not silently convert a rate-limit response into a clean breach result. The free endpoint returns breach names; richer commercial access and higher limits are provided separately by XposedOrNot.

The email address is included in the API request path and is sent to XposedOrNot. The request uses HTTPS, but this still discloses the address to that service. Review XposedOrNot's privacy policy and API terms before using the integration. This project does not store results in a remote database; reports are saved locally.

XposedOrNot's API implementation is open source. This project calls its documented public endpoint directly using `requests`; it does not require the separate XposedOrNot Python SDK.

## Output

For a target such as `octocat`, the tool generates:

- `output/octocat_report.json` — structured results and scan coverage.
- `output/octocat_summary.txt` — human-readable findings and limitations.
- `output/octocat_visualization.png` — a bar chart of confirmed findings.

For an email target, the breach category is populated by XposedOrNot. For a username target, breach lookup is marked `not_applicable`; the tool checks only the supported public profile services.

## How the exposure indicator works

The score is a demonstration heuristic, not a measurement of the probability that an account will be compromised:

| Signal | Points | Maximum |
|---|---:|---:|
| Each XposedOrNot breach record | 15 | 60 |
| Each confirmed public profile | 5 | 20 |

Levels: **LOW** (0–9), **MODERATE** (10–24), **HIGH** (25–49), and **CRITICAL** (50+). Scores are capped at 80 because the two signal categories have a combined maximum of 80 points. If no source returns a usable result, the score is `UNKNOWN`, not zero.

A public profile is not inherently a vulnerability. The indicator only counts the presence of the selected public profile endpoints; it does not evaluate account security, privacy settings, or the sensitivity of profile content.

## Run tests

```powershell
py -m unittest discover -s tests -v
```

The tests mock external HTTP responses, so they do not require API keys or live network requests.

## Current scope and limitations

- Only GitHub and Reddit profile checks are implemented for usernames. X/Twitter is intentionally not treated as verified because a normal webpage HTTP 200 response is not reliable evidence that a profile exists.
- XposedOrNot checks email addresses only; it does not find every breach, and a clear result does not prove an address has never been exposed.
- XposedOrNot's free endpoint has per-IP hourly and daily limits. The API can change or become unavailable; the report preserves errors and unavailable states rather than converting them into “not found.”
- Reddit may restrict automated profile requests. A `403` means the lookup was denied, not that the account does not exist.
- The tool accepts an email address or a platform username, not a person's real name. A real-name search feature would require a separate, carefully evaluated source and disambiguation process.
- This is an educational OSINT project, not a complete digital-footprint inventory or professional security assessment.

## Data handling

The tool does not store results in a remote database. Reports are saved locally in the output directory. Review and delete generated reports when they are no longer needed. Do not commit generated reports, email addresses, API keys, or other personal information.

## API references

- [XposedOrNot API documentation](https://xposedornot.com/api_doc)
- [XposedOrNot API source code](https://github.com/XposedOrNot/XposedOrNot-API)
- [GitHub REST API — Get a user](https://docs.github.com/en/rest/users/users#get-a-user)
- [Reddit](https://www.reddit.com/)

## License

MIT — see [LICENSE](LICENSE).
