# AI-Multi-Cloud-Cyber-Defense

## Overview

A multi-cloud cybersecurity monitoring prototype designed to detect potential attack chains across AWS and Microsoft Azure.

## Features

- Multi-cloud log analysis
- Threaat detection
- Attack correlation
- Time-based correlation
- Detection explanations

## Technologies

- Python
- JSON
- AWS
- Microsoft Azure
- Git and GitHub

## Example Detection

Attack Path: Azure -> AWS
Time Gap: 120 seconds
Threat Level: Critical

## How to Run

'''bash
pyhton main.py
'''

## Current Status

Rule-based detection using simulated cloud logs.

## Future Development

- AI-powered anomaly detection
- Machine learning
- AWS CloudTrail integration
- Azure Monitor integration
- Real-time security dashboard

## Mission

Protect digital infrastructure through intelligent multi-cloud cybersecurity.

## Security Dashboard

- Flask-based web dashboard
- AWS and Azure simulated log analysis
- Automated risk assessment
- Risk score visualization
- Critical threat alerts
- JSON and text report generation

## How to Runtxt

1. py -m pip install -r requirements.txt
2. py main.py
3. py dashboard.py

Open http://127.0.0.1:5000


## Current Scope

Rule-based analysis using simulated cloud logs.
Live cloud integration and machine learning are planned for future development.

## Security Dashboard

![Security Dashboard](dashboard.png)

## Systemm Architecture

```text
AWS / Azure (Simulated Logs)
        ↓
     Log Analysis
        ↓
    Threat Detection
        ↓
    Risk Assesssment
        ↓
    Security Dashboard
```

