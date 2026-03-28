# Log Analysis Web Platform

A cloud-hosted web platform for analysing **security and system logs** and extracting useful investigation artefacts such as IP activity, authentication events, suspicious behaviour patterns and potential security incidents.

The system allows users to upload log files, automatically analyse them, store the results in a database, and explore the findings through a web interface.

The goal is to create a **mini security log investigation platform**, similar to simplified SIEM (Security Information and Event Management) tools used in real security operations centres.

---

# Project Goals

This project aims to build a platform that can:

- Upload and manage log files through a web interface
- Automatically analyse logs for security-relevant events
- Extract structured information from raw logs
- Identify suspicious behaviour using detection heuristics
- Store analysis results in a database
- Allow investigators to explore results through a dashboard

The platform acts as a simplified **security log investigation tool**.

---

# Core Features

## Log Upload

Users can upload log files through the web interface.

Supported logs may include:

- Web server logs
- Authentication logs
- System logs
- Application logs
- Security logs

The system will:

- Validate the uploaded file
- Store the log file securely
- Trigger automated analysis

---

## Automated Log Analysis

Once a log file is uploaded, an analysis pipeline extracts information including:

- Source IP addresses
- Failed login attempts
- Authentication activity
- Suspicious request patterns
- Error events
- Timeline of events

The extracted data is stored in structured format for investigation.

---

## Detection and Findings

The system generates investigation findings using simple security heuristics such as:

- Multiple failed login attempts
- Unusual IP activity
- High frequency requests from the same source
- Suspicious error patterns
- Access from unusual locations or times

Each finding includes:

- Severity level
- Description
- Evidence from the logs

---

## Investigation Dashboard

Users can explore analysis results through a web interface.

Key dashboard features include:

- Case overview
- Findings summary
- IP activity tables
- Authentication event tables
- Event timeline
- Filtering and search

---

# System Architecture

```
User
  │
  ▼
Web Interface
  │
  ▼
Django Backend API
  │
  ├── PostgreSQL Database
  │
  ├── S3 Storage (Log files)
  │
  ▼
Analysis Worker
  │
  ▼
Log Parsing + Detection Engine
```

System workflow:

```
Upload Log File
      ↓
Store file in S3
      ↓
Create case record
      ↓
Trigger analysis job
      ↓
Parse logs and extract events
      ↓
Store structured results in database
      ↓
Display findings in dashboard
```

---

# Technology Stack

## Backend

- Python
- Django
- Django REST Framework

Used for:

- API endpoints
- authentication
- database integration
- case management

---

## Log Analysis

- Python log parsing scripts
- Regular expressions
- Structured data extraction

Used to convert raw logs into structured security events.

---

## Database

- PostgreSQL

Stores:

- cases
- log events
- IP activity
- authentication events
- findings

---

## Cloud Infrastructure

- AWS S3 – log file storage
- AWS RDS – PostgreSQL database
- AWS EC2 or ECS – backend hosting
- AWS SQS or Redis – background job queue
- CloudWatch – logging and monitoring

---

## Frontend

Options:

- Django templates
- React frontend using the API

The interface allows users to:

- upload log files
- browse investigation cases
- view findings
- analyse extracted security events

---

# Repository Structure

```
log-analysis-platform
│
├── backend
│   └── Django server
│
├── analysis
│   └── log parsing and detection logic
│
├── frontend
│   └── user interface
│
├── docs
│   └── architecture diagrams and documentation
│
├── sample_logs
│   └── example logs for testing
│
└── README.md
```

---

# Roles and Responsibilities

## Denis

Primary focus: **Security analysis and log investigation logic**

Responsibilities:

- Design log analysis pipeline
- Implement log parsing logic
- Extract structured events from logs
- Implement detection heuristics
- Generate investigation findings
- Provide sample log datasets
- Ensure analysis runs safely and efficiently

Primary modules owned:

```
analysis/
```

---

## Matt

Primary focus: **Backend architecture, database and infrastructure**

Responsibilities:

- Implement Django backend API
- Design database schema
- Implement log upload system
- Store and manage log files
- Deploy and manage AWS infrastructure
- Implement background worker system
- Integrate analysis results with database

Primary modules owned:

```
backend/
database schema
infrastructure
```

---

# Development Plan

## Phase 1 – Local Prototype

Goal: build a working pipeline locally.

Tasks:

- Setup Django backend
- Create log parsing prototype
- Implement file upload endpoint
- Store analysis output
- Display basic results

---

## Phase 2 – Asynchronous Processing

Goal: improve performance and reliability.

Tasks:

- Implement background worker queue
- Process log analysis asynchronously
- Improve detection heuristics
- Store structured results in database

---

## Phase 3 – Web Interface

Goal: create an investigation dashboard.

Tasks:

- Upload interface
- Case listing page
- Findings page
- Event tables
- Filtering and search

---

## Phase 4 – Cloud Deployment

Goal: deploy the system on AWS.

Tasks:

- Configure S3 storage
- Deploy backend server
- Configure database
- Run analysis workers
- Enable logging and monitoring

---

# Example Analysis Output

Example structured output produced by the log analysis pipeline:

```json
{
  "events": [],
  "ip_activity": [],
  "authentication_events": [],
  "errors": [],
  "findings": []
}
```

This structured output is stored in the database and displayed in the investigation dashboard.

---

# Future Improvements

Possible future features:

- threat intelligence integration
- anomaly detection
- attack pattern detection
- timeline visualisation
- log correlation
- IOC export functionality
- advanced filtering and search

---

# Authors

Denis – Security Analysis and Detection Logic

Matt – Backend Architecture and Infrastructure