# Shadow Security Scanner

A Python-based web application vulnerability assessment tool developed as an MCA project.

## Project Overview

Shadow Security Scanner is a lightweight web security assessment platform that performs automated passive checks on authorized web applications.

It identifies selected security weaknesses and presents findings with severity levels, evidence and remediation recommendations.

## Features

- Web application crawling
- Security header analysis
- Cookie security checks
- HTML form security analysis
- Severity-based finding classification
- Finding deduplication
- Remediation recommendations
- SQLite scan history
- Flask-based web dashboard
- Security report generation

## Technologies Used

- Python
- Flask
- Requests
- BeautifulSoup
- SQLite
- HTML and CSS
- Docker
- OWASP Juice Shop for local testing

## Installation

Clone the repository:

```bash
git clone https://github.com/ShadowFaiz/Shadow-Security-Scanner.git
```

Navigate to the project directory:

```bash
cd Shadow-Security-Scanner
```

Create a virtual environment:

```bash
python -m venv venv
```

Activate it on Windows:

```cmd
venv\Scripts\activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Run the Application

```bash
python app.py
```

Open your browser:

http://127.0.0.1:5000

## Testing Environment

OWASP Juice Shop can be used as a local security testing application:

```bash
docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop
```

## Security Notice

This tool is intended for educational purposes and authorized security assessments only.

Only scan systems for which you have explicit permission.

The scanner performs selected passive security checks and does not guarantee detection of all vulnerabilities.

## Project Type

Master of Computer Applications (MCA) – Academic Project

## Author

[MOHD FAIZAN]
