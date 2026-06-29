# 🛡️ InsiderGuard — AI-Powered Insider Threat Detection System

> A real-time behavioral analytics platform that detects, scores, and responds to insider threats using machine learning, built for enterprise security simulation.

---

## 📌 Table of Contents

- [Overview](#-overview)
- [Problem Statement](#-problem-statement)
- [Key Features](#-key-features)
- [System Architecture](#-system-architecture)
- [Tech Stack](#-tech-stack)
- [Project Structure](#-project-structure)
- [Data Layer](#-data-layer)
- [ML / AI Models](#-ml--ai-models)
- [Backend API](#-backend-api)
- [Frontend Dashboard](#-frontend-dashboard)
- [Automated Response Simulation](#-automated-response-simulation)
- [Gamified Security Awareness](#-gamified-security-awareness)
- [Demo Scenarios](#-demo-scenarios)
- [Getting Started](#-getting-started)
- [Environment Variables](#-environment-variables)
- [API Reference](#-api-reference)
- [Risk Score Interpretation](#-risk-score-interpretation)
- [Why This Matters](#-why-this-matters)

---

## 🔍 Overview

**InsiderGuard** is an end-to-end insider threat detection and response system that ingests simulated enterprise activity logs, runs them through machine learning anomaly detection models, assigns per-user risk scores, and surfaces actionable insights through an interactive Next.js dashboard.

The system mimics the behavioral analytics stack used by real enterprise security operations centers (SOCs) — but compressed into a hackathon-ready, judge-friendly demo.

---

## 🚨 Problem Statement

Insider threats — malicious or negligent actions by employees, contractors, or partners — account for a significant portion of enterprise data breaches. Unlike external attacks, insider threats are:

- **Hard to detect** — actors already have legitimate credentials
- **High impact** — they know exactly where sensitive data lives
- **Delayed discovery** — average detection time is 197 days

Traditional rule-based security tools (firewalls, DLP) fail to catch subtle behavioral anomalies. InsiderGuard applies unsupervised machine learning to baseline normal behavior and flag statistical deviations in real time.

---

## ✨ Key Features

| Feature | Description |
|---|---|
| 📊 Real-time Risk Scoring | Per-user 0–100 risk score updated on every new event |
| 🤖 Dual ML Models | Isolation Forest (tabular) + LSTM Autoencoder (sequential) |
| 🗂️ Multi-log Ingestion | Login, file access, HR/finance, USB device logs |
| 🎨 Color-coded Dashboard | Green / Yellow / Red risk status with live updates |
| ⏱️ Timeline View | Per-user event timeline with anomaly markers |
| 🔒 Isolation Simulation | One-click user isolation with simulated access revocation |
| 📧 Automated Alerting | Fake email alert + on-screen notification on critical events |
| 📝 Incident Summaries | Auto-generated natural language incident reports |
| 🎮 Security Awareness Quiz | In-app quiz triggered on yellow-zone anomalies |
| 🎬 Live Demo Scenarios | 3 scripted scenarios runnable in real time for judges |

---

## 🏗️ System Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    DATA GENERATION                       │
│         Python script → Synthetic enterprise logs        │
│   (normal behavior + injected anomaly scenarios)        │
└──────────────────────┬──────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────┐
│                   PostgreSQL Database                    │
│  login_logs | file_access_logs | hr_logs | usb_logs     │
│  users | risk_scores | incidents | quiz_responses        │
└──────────────────────┬──────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────┐
│              ML / AI Anomaly Detection                   │
│   Isolation Forest (tabular) + LSTM Autoencoder (seq)   │
│         → Unified Risk Score (0–100) per user           │
└──────────────────────┬──────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────┐
│                  FastAPI Backend                         │
│   REST endpoints for users, timelines, alerts,          │
│   isolation actions, incident generation                │
└──────────────────────┬──────────────────────────────────┘
                       │
                       ▼
┌─────────────────────────────────────────────────────────┐
│               Next.js Frontend Dashboard                │
│  Main panel | Timeline view | Response panel | Quiz     │
└─────────────────────────────────────────────────────────┘
```

---

## 🛠️ Tech Stack

| Layer | Technology | Purpose |
|---|---|---|
| Data Generation | Python | Synthetic log generation with anomaly injection |
| Database | PostgreSQL | Persistent structured log storage |
| ML Models | scikit-learn, TensorFlow/Keras | Isolation Forest + LSTM Autoencoder |
| Backend | FastAPI | REST API, model inference, alert logic |
| Frontend | Next.js (React) | Dashboard UI |
| Styling | Tailwind CSS | Responsive, judge-friendly design |
| ORM | SQLAlchemy | Database abstraction |

---

## 📁 Project Structure

```
insiderguard/
├── data_generation/
│   ├── generate_logs.py          # Synthetic log generator
│   ├── inject_anomalies.py       # Anomaly scenario injector
│   └── schema.sql                # PostgreSQL schema
│
├── ml_models/
│   ├── feature_engineering.py   # Per-user feature extraction
│   ├── isolation_forest.py      # Tabular anomaly model
│   ├── lstm_autoencoder.py      # Sequential anomaly model
│   ├── risk_scorer.py           # Unified 0–100 risk scoring
│   └── models/                  # Saved model artifacts
│
├── backend/
│   ├── main.py                  # FastAPI app entry point
│   ├── routers/
│   │   ├── users.py             # /users endpoints
│   │   ├── timeline.py          # /timeline endpoints
│   │   ├── alerts.py            # /alerts endpoints
│   │   └── response.py          # /isolate, /notify endpoints
│   ├── models.py                # SQLAlchemy models
│   ├── database.py              # DB connection
│   └── incident_generator.py   # Natural language incident summaries
│
├── frontend/
│   ├── app/
│   │   ├── page.tsx             # Main dashboard
│   │   ├── timeline/[userId]/   # Per-user timeline
│   │   └── components/
│   │       ├── UserCard.tsx     # Risk-colored user cards
│   │       ├── RiskBadge.tsx    # Green/Yellow/Red badge
│   │       ├── Timeline.tsx     # Event timeline chart
│   │       ├── ResponsePanel.tsx# Isolate/Alert buttons
│   │       ├── IncidentModal.tsx # Incident summary popup
│   │       └── SecurityQuiz.tsx # Gamified quiz component
│   └── lib/
│       └── api.ts               # API client
│
├── docs/
│   ├── research_paper.pdf       # IEEE-formatted research paper
│   ├── activity_log.md          # Project activity log
│   └── roadmap.docx             # Implementation roadmap
│
├── .env.example
├── requirements.txt
├── package.json
└── README.md
```

---

## 📂 Data Layer

### Log Types

The system ingests four categories of enterprise activity logs, all stored in PostgreSQL:

#### 1. Login Logs
```
user_id | timestamp | ip_address | geo_location | device_id | success
```
Captures login events including location and device. Anomalies: off-hours logins, geographically impossible sessions (impossible travel).

#### 2. File Access Logs
```
user_id | file_id | action (read/write/download) | file_size_mb | timestamp
```
Tracks data interactions. Anomalies: mass downloads, access to out-of-role files.

#### 3. HR / Finance Access Logs
```
user_id | role | resource_id | action | timestamp
```
Monitors access to sensitive systems. Anomalies: access by unauthorized roles, bulk record reads.

#### 4. USB / External Device Logs
```
user_id | device_id | file_size_mb | timestamp
```
Captures data exfiltration via removable media. Anomalies: large transfers, unapproved devices.

### Data Generation

Logs are generated once as a seeding step. Live demos trigger pre-scripted scenario insertions — not full regeneration.

```bash
# Seed the database with synthetic logs
python data_generation/generate_logs.py --users 50 --days 30

# Inject a specific anomaly scenario
python data_generation/inject_anomalies.py --scenario late_night_download --user_id 103
```

---

## 🤖 ML / AI Models

### Why These Models?

| Model | Task | Reason for Selection |
|---|---|---|
| Isolation Forest | Tabular anomaly scoring | Fast, unsupervised, no labeled data needed |
| LSTM Autoencoder | Sequential behavioral patterns | Detects deviations in activity order/timing |

More complex alternatives (One-Class SVM, supervised Random Forest, Graph Neural Networks) were intentionally excluded — they require labeled data or significantly more training infrastructure, both impractical in a hackathon context.

### How They Work

**Isolation Forest** builds a baseline of "normal" tabular features per user:
- Mean and variance of login times
- Typical file access sizes
- Expected IP/geo ranges
- Normal resource access frequency

It assigns an anomaly score by measuring how quickly a data point can be isolated from the rest — outliers isolate faster.

**LSTM Autoencoder** models the *sequence* of user actions over time. It learns to reconstruct normal behavioral patterns. When reconstruction error is high (the model can't predict the next action well), that sequence is flagged as anomalous.

### Risk Score

Both models output signals that are combined into a unified **0–100 risk score**:

```
Risk Score = 0.5 × (Isolation Forest score) + 0.5 × (LSTM reconstruction error)
```

Scores are normalized and scaled to the 0–100 range for consistent dashboard presentation.

---

## 🔌 Backend API

Built with **FastAPI** for automatic OpenAPI documentation and high performance.

### Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/users` | List all users with current risk scores and status |
| `GET` | `/timeline/{user_id}` | Full activity timeline with anomaly markers |
| `GET` | `/alerts` | Recent alerts across all users |
| `POST` | `/isolate/{user_id}` | Simulate user isolation (marks in DB, no actual network change) |
| `POST` | `/notify/{user_id}` | Trigger simulated email alert, log to DB |
| `GET` | `/incident/{user_id}` | Generate and return natural language incident summary |
| `POST` | `/quiz/response` | Store quiz response for a user |
| `POST` | `/demo/{scenario}` | Inject a live demo scenario into the DB |

### Running the Backend

```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

API docs available at: `http://localhost:8000/docs`

---

## 🎨 Frontend Dashboard

Built with **Next.js** and styled with **Tailwind CSS** for a clean, judge-friendly interface.

### Main Panel

Displays all monitored users as cards, color-coded by risk level:

- 🟢 **Green (0–39)** — Normal behavior
- 🟡 **Yellow (40–69)** — Suspicious, monitoring elevated
- 🔴 **Red (70–100)** — Critical, immediate action recommended

### Timeline View

Click any user to open their activity timeline:
- Events plotted chronologically
- Anomalous events visually highlighted
- Hoverable tooltips showing event details and anomaly score

### Response Panel

Available on any user's detail view:
- **Isolate User** → Marks user as isolated in the DB; dashboard updates to show "ISOLATED" badge
- **Send Email Alert** → Triggers simulated alert notification; status shown in UI
- **View Incident Summary** → Opens modal with auto-generated incident description

### Running the Frontend

```bash
cd frontend
npm install
npm run dev
```

Dashboard available at: `http://localhost:3000`

---

## 🤖 Automated Response Simulation

When a critical anomaly is detected (Risk Score ≥ 70), the following automated response chain is triggered:

1. **User Isolation** — User is flagged as `isolated: true` in the database. The dashboard displays a red "ISOLATED" status indicator. *(No actual network access is modified — this is a simulation.)*

2. **Email Alert** — A structured alert is logged to the database and shown as a notification in the frontend. Example:

   ```
   SECURITY ALERT — High Risk User Detected
   
   User: John D. (ID: 103)
   Risk Score: 92/100
   Trigger: 2.1 GB finance data downloaded at 02:14 AM
   Source IP: 185.220.101.x (Russia)
   
   Recommended Action: Suspend account access immediately.
   ```

3. **Incident Summary** — An auto-generated natural language report is produced:

   > *"User 103 downloaded 2GB of finance data at 2:14 AM from an unusual IP in Russia. This is 18× their normal download volume and occurred outside their typical working hours (9 AM–6 PM IST). Risk Score: 92/100. Suggested Action: Suspend account access and escalate to SOC."*

---

## 🎮 Gamified Security Awareness

For **Yellow zone** users (Risk Score 40–69) — suspicious but not yet critical — an **in-app security awareness quiz** is triggered automatically.

**Purpose:** Reduce *accidental* insider risk by testing whether the user understands security policies.

**Example Questions:**
- *"What should you do if you receive a suspicious email attachment?"*
- *"Is it acceptable to copy company files to a personal USB drive?"*
- *"What should you do if you notice unusual activity in your account?"*

**Mechanics:**
- Quiz popup appears on the user's (simulated) screen
- Responses are stored in PostgreSQL
- Over time, quiz data builds a risk profile distinguishing negligent users from malicious ones
- Correct answers may lower the effective risk score; wrong answers escalate it

---

## 🎬 Demo Scenarios

Three scripted scenarios can be triggered live during a demo via the dashboard or API:

### Scenario 1 — Late-Night Data Download 🌙
```
POST /demo/late_night_download
```
**What happens:** User 103 downloads 2.1 GB of financial records at 2:14 AM.

**Expected output:**
- Risk score spikes to 92
- Red alert on dashboard
- Incident summary auto-generated
- Isolation + email alert triggered

---

### Scenario 2 — Multiple Restricted Folder Access 📁
```
POST /demo/restricted_access
```
**What happens:** User 47 accesses 14 HR and payroll records in 8 minutes, outside their job role.

**Expected output:**
- Risk score moves to 58 (Yellow zone)
- Security awareness quiz triggered
- Timeline highlights the rapid access burst

---

### Scenario 3 — Impossible Travel Login 🌍
```
POST /demo/impossible_travel
```
**What happens:** User 89 logs in from Mumbai at 10:00 AM, then from New York at 10:28 AM (physically impossible).

**Expected output:**
- Risk score spikes to 87
- Critical alert: "Impossible travel detected"
- User automatically isolated
- Incident summary generated with geo details

---

## 🚀 Getting Started

### Prerequisites

- Python 3.10+
- Node.js 18+
- PostgreSQL 14+
- pip, npm

### 1. Clone the Repository

```bash
git clone https://github.com/yourusername/insiderguard.git
cd insiderguard
```

### 2. Set Up PostgreSQL

```bash
psql -U postgres
CREATE DATABASE insiderguard;
\q

psql -U postgres -d insiderguard -f data_generation/schema.sql
```

### 3. Set Up the Backend

```bash
cd backend
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp ../.env.example .env   # Fill in your DB credentials
uvicorn main:app --reload --port 8000
```

### 4. Seed the Database

```bash
cd data_generation
python generate_logs.py --users 50 --days 30
```

### 5. Train the ML Models

```bash
cd ml_models
python isolation_forest.py --train
python lstm_autoencoder.py --train
```

### 6. Set Up the Frontend

```bash
cd frontend
npm install
cp ../.env.example .env.local   # Fill in your API URL
npm run dev
```

### 7. Open the Dashboard

Navigate to `http://localhost:3000`

---

## 🔐 Environment Variables

Create a `.env` file in the project root based on `.env.example`:

```env
# Database
DATABASE_URL=postgresql://postgres:password@localhost:5432/insiderguard

# Backend
API_HOST=0.0.0.0
API_PORT=8000
SECRET_KEY=your-secret-key

# Frontend
NEXT_PUBLIC_API_URL=http://localhost:8000

# Email Simulation (no real emails sent)
ALERT_EMAIL_LOG=true
```

---

## 📡 API Reference

### `GET /users`

Returns all monitored users with current risk scores.

**Response:**
```json
[
  {
    "user_id": 103,
    "name": "John D.",
    "department": "Finance",
    "risk_score": 92,
    "status": "isolated",
    "last_active": "2024-01-15T02:14:00Z"
  }
]
```

### `GET /timeline/{user_id}`

Returns full event timeline for a specific user.

**Response:**
```json
{
  "user_id": 103,
  "events": [
    {
      "timestamp": "2024-01-15T02:14:00Z",
      "event_type": "file_download",
      "details": { "file_size_mb": 2100, "destination": "external" },
      "anomaly_score": 0.94,
      "is_anomalous": true
    }
  ]
}
```

### `POST /isolate/{user_id}`

Marks a user as isolated in the database.

**Response:**
```json
{ "status": "success", "message": "User 103 has been isolated." }
```

---

## 🎯 Risk Score Interpretation

| Score Range | Status | Color | Recommended Action |
|---|---|---|---|
| 0 – 39 | Normal | 🟢 Green | No action required |
| 40 – 54 | Elevated | 🟡 Yellow | Monitor closely; trigger awareness quiz |
| 55 – 69 | Suspicious | 🟠 Orange | Security team review recommended |
| 70 – 84 | High Risk | 🔴 Red | Isolate and alert SOC |
| 85 – 100 | Critical | 🚨 Critical | Immediate suspension + escalation |

---

## 💡 Why This Matters

- **Insider threats cost enterprises $15.4M annually on average** (Ponemon Institute, 2022)
- **AI + behavioral analytics** is the next frontier in zero-trust security
- Traditional tools flag rules; InsiderGuard learns *normal* and flags *deviation*
- The gamified awareness layer addresses the often-overlooked *accidental* insider risk
- The system is designed to be **explainable** — every alert includes the specific events that drove the score

---

## 👩‍💻 Author

Built as a hackathon project exploring the intersection of AI and enterprise cybersecurity.

---

## 📄 License

This project is built for demonstration and educational purposes.

---

*"The most dangerous threats come from inside the building."*