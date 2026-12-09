# SecureWatch --- Python-Based Mini-SOC Prototype

SecureWatch is an educational, locally run Mini Security Operations
Centre (Mini-SOC) prototype built with Python, Flask and SQLite. It
demonstrates structured security-log import, rule-based detection, alert
evidence linking, incident review and analyst investigation
documentation.

> **Project status:** Educational prototype. It is not a production SIEM
> or a continuously monitored enterprise security platform. The
> demonstration records are synthetic laboratory data.

## Contents

-   `app.py` --- Flask application entry point
-   `config.py` --- application configuration
-   `requirements.txt` --- Python dependencies
-   `SecureWatch_Technical_Project_Report.pdf` --- technical project report
-   `database/` --- SQLite connection, schema/model code and project
    database
-   `modules/` --- log processing, detection and incident-related logic
-   `templates/` --- HTML pages
-   `static/` --- CSS and other static assets
-   `data/` --- sample security-event data
-   `reports/` --- report output location
-   `evidence/` --- verification screenshots and exported incident
    report

## Requirements

-   Python 3
-   `pip`
-   A Linux environment (the project was developed and tested on Parrot
    OS)
-   A web browser

The project was developed with Python 3.13.5. Other Python versions may
work, but have not all been verified.

## Installation

Open a terminal in the extracted project directory.

``` bash
cd SecureWatch
```

Create and activate a virtual environment:

``` bash
python3 -m venv venv
source venv/bin/activate
```

Install the dependencies:

``` bash
pip install -r requirements.txt
```

## Configuration

For a local demonstration, set a session secret and disable Flask debug
mode:

``` bash
export SECUREWATCH_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
export SECUREWATCH_DEBUG=0
```

Keep the secret private. Do not commit real secrets to source control.

## Run SecureWatch

Start the application:

``` bash
python app.py
```

Open this address in a browser:

``` text
http://127.0.0.1:5000
```

To stop the server, return to the terminal and press `Ctrl+C`.

## Main application areas

-   **Dashboard:** summary view of security activity.
-   **Security Events:** view stored events and use the JSONL import
    workflow.
-   **Alerts:** review alerts and their associated evidence.
-   **Incidents:** review incident summaries, timelines and
    investigation records.
-   **Investigation Worksheet:** document findings, save a draft and
    submit it for senior review.
-   **Incident Assessment / Report:** review incident assessment
    information and export an incident report.

## JSONL input

The importer accepts JSON Lines (`.jsonl`) files. Each line is expected
to contain one JSON object representing a security event. The
application configuration sets a maximum upload size of 5 MB.

A successful import, duplicate-file handling and partial import were
exercised using synthetic test files. The evidence folder contains the
recorded results where available.

## Detection rules

The detection engine contains four rules:

1.  Repeated failed login attempts.
2.  Successful login following repeated failures.
3.  Privilege-change activity.
4.  Unexpected service activity.

**Important integration note:** During the recorded verification, the
detection engine was invoked directly from Python. Automatic execution
of detection immediately after a JSONL upload was not verified. Do not
assume that importing a file automatically runs all detection rules.

## Database

The project uses SQLite. The submission package includes the database as
it existed during verification so the evaluator can inspect the
demonstration records.

Do not delete or overwrite the supplied database before first viewing
the application. If you need a clean test environment, make a separate
copy of the project and database first.

## Verification summary

The following behaviours were exercised with the supplied synthetic
dataset:

-   Main dashboard and application pages loaded.
-   JSONL import: 7 processed, 0 failed, 7 saved.
-   Duplicate upload was identified and did not add duplicate records.
-   Partial import: 2 accepted and saved, 2 rejected.
-   Four detection rules executed: 7 detections reported and 4 new
    alerts generated.
-   A second detection execution generated 0 new alerts; database counts
    remained unchanged.
-   Eight alert records had supporting evidence links.
-   Alert, event and incident detail navigation was exercised.
-   Investigation worksheet draft saving and persistence were exercised.
-   Worksheet submission and access to the senior-review interface were exercised using fictional laboratory data; completion of a senior review was not demonstrated.
-   Incident assessment page opened.
-   Incident report downloaded and inspected as an HTML file.

See the `evidence/` directory and the accompanying
`SecureWatch_Technical_Project_Report.pdf` for the recorded test details.

## Security and use limitations

-   Use synthetic or explicitly approved log data only.
-   This is a local educational prototype, not a production security
    monitoring platform.
-   Do not expose the Flask development server to untrusted networks.
-   Before any deployment beyond local demonstration, perform a security
    review, configure a securely managed secret, disable debug mode and
    use a production WSGI deployment.
-   Detection accuracy against real enterprise telemetry, production
    performance, concurrent-user behaviour and long-duration monitoring
    have not been established.

## Troubleshooting

**Port 5000 is already in use**

Stop the other local application using that port, or identify the
process before restarting SecureWatch. Do not terminate an unknown
process blindly.

**Dependency installation fails**

Confirm that the virtual environment is active:

``` bash
which python
```

The path should point inside the project's `venv` directory.

**The browser cannot connect**

Confirm that `python app.py` is still running and that the browser
address is `http://127.0.0.1:5000`.

## Project handover

For evaluation, extract the ZIP archive, install dependencies using the
steps above, run the application locally and inspect the evidence
directory and technical report. The included database contains the
demonstration records used during the verification session.
