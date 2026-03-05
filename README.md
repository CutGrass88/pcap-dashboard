# PCAP Analysis Web Platform

A cloud-hosted web platform for analysing **PCAP network captures** and extracting useful investigation artefacts such as DNS queries, flows, HTTP requests, TLS information and potential suspicious indicators.

The system allows users to upload PCAP files, automatically analyse the traffic, store the results in a database, and explore the findings through a web interface.

The goal is to create a **mini network-forensics investigation platform**, similar to tools used in real SOC (Security Operations Centre) environments.

---

# Project Goals

This project aims to build a platform that can:

- Upload and manage PCAP files through a web interface
- Automatically analyse captured network traffic
- Extract useful network artefacts such as DNS, flows, HTTP and TLS
- Identify potentially suspicious behaviour using basic detection heuristics
- Store analysis results in a database
- Allow investigators to explore the results through a dashboard

The platform acts as a simplified **network investigation tool**.

---

# Core Features

## PCAP Upload

Users can upload PCAP files through the web interface.

The system will:

- Validate the uploaded file
- Store the PCAP securely
- Trigger automated traffic analysis

---

## Automated Traffic Analysis

Once a PCAP is uploaded, an analysis pipeline extracts information including:

- Network flows
- DNS queries and responses
- HTTP hosts and requests
- TLS handshake metadata
- Timeline of traffic events

All extracted information is stored in structured format for investigation.

---

## Detection and Findings

The system generates investigation findings using simple heuristics such as:

- Top talkers (largest traffic sources)
- Suspicious or uncommon ports
- Excessive DNS failures (NXDOMAIN)
- Unusual domain patterns
- Suspicious user agents

Each finding includes:

- Severity level
- Description
- Evidence

---

## Investigation Dashboard

Users can explore analysis results through a web interface.

Key dashboard features:

- Case overview
- Findings summary
- DNS activity tables
- Network flow tables
- Timeline of events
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
  ├── S3 Storage (PCAP files)
  │
  ▼
Analysis Worker
  │
  ▼
PCAP Parsing + Detection Engine
```

System workflow:

```
Upload PCAP
     ↓
Store file in S3
     ↓
Create case record
     ↓
Trigger analysis job
     ↓
Parse PCAP and extract artefacts
     ↓
Store results in database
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

## PCAP Analysis

- tshark (Wireshark CLI)
- Python processing scripts

Used to extract structured data from PCAP files.

---

## Database

- PostgreSQL

Stores:

- cases
- network flows
- DNS records
- HTTP requests
- TLS metadata
- findings

---

## Cloud Infrastructure

- AWS S3 – PCAP file storage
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

- upload PCAP files
- browse investigation cases
- view findings
- analyse extracted network artefacts

---

# Repository Structure

```
pcap-analysis-web
│
├── backend
│   └── Django server
│
├── analysis
│   └── PCAP parsing and detection logic
│
├── frontend
│   └── user interface
│
├── docs
│   └── architecture diagrams and documentation
│
├── sample_pcaps
│   └── example PCAP files for testing
│
└── README.md
```

---

# Roles and Responsibilities

## Denis

Primary focus: **Cybersecurity and PCAP analysis**

Responsibilities:

- Design the PCAP analysis pipeline
- Implement packet parsing logic
- Extract network artefacts from PCAP files
- Implement detection heuristics
- Generate investigation findings
- Provide test PCAP datasets
- Ensure analysis runs safely and reliably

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
- Implement PCAP upload system
- Store and manage PCAP files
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
- Create PCAP parsing prototype
- Implement file upload endpoint
- Store analysis output
- Display basic results

---

## Phase 2 – Asynchronous Processing

Goal: improve performance and reliability.

Tasks:

- Implement background worker queue
- Process PCAP asynchronously
- Improve detection heuristics
- Store structured results in database

---

## Phase 3 – Web Interface

Goal: create an investigation dashboard.

Tasks:

- Upload interface
- Case listing page
- Findings page
- Traffic tables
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

Example structured output produced by the analysis pipeline:

```json
{
  "flows": [],
  "dns": [],
  "http": [],
  "tls": [],
  "findings": []
}
```

This structured output is stored in the database and displayed in the investigation dashboard.

---

# Future Improvements

Possible future features:

- Malware traffic detection rules
- Network graph visualisation
- Timeline visualisation
- Threat intelligence enrichment
- IOC export functionality
- Advanced filtering and search

---

# Authors

Denis – PCAP Analysis and Detection Logic  
Matt – Backend Architecture and Infrastructure