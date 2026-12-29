# Raw Log Analysis & Automated Incident Response using Shuffle SOAR

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Ubuntu%2022.04-orange?logo=ubuntu" />
  <img src="https://img.shields.io/badge/Automation-Shuffle%20SOAR-blue" />
  <img src="https://img.shields.io/badge/Language-Python-yellow?logo=python" />
  <img src="https://img.shields.io/badge/Log%20Format-JSON-green" />
  <img src="https://img.shields.io/badge/Project-Cybersecurity-red" />
</p>

## 📌 Project Overview

This project demonstrates a Python-based security log analysis and automated incident response solution integrated with **Shuffle SOAR**.

It processes raw Linux authentication logs, extracts security events, identifies suspicious login activity, generates structured JSON alerts, and forwards detected incidents to Shuffle SOAR through webhooks.

The objective is to demonstrate how security analysts can automate repetitive log analysis and incident response activities without requiring a dedicated SIEM platform.

## 🎯 Project Objectives

- Ingest raw Linux authentication log files.
- Parse and normalize security events using Python.
- Identify suspicious SSH authentication activity.
- Detect potential brute-force login attempts.
- Generate structured JSON security alerts.
- Forward detected alerts to Shuffle SOAR using webhooks.
- Automate incident notification and response workflows.

## 🏗️ System Architecture

```text
              RAW LOG FILES
                    |
                    v
          Linux Authentication Logs
                    |
                    v
             Python Log Parser
                    |
                    v
             JSON Event Output
                    |
                    v
             Detection Engine
                    |
                    v
          SSH Brute-Force Detection
                    |
                    v
           Security Alert (JSON)
                    |
                    v
            Shuffle SOAR Webhook
                    |
                    v
           Threat Intelligence
                    |
                    v
           Incident Notification
                    |
                    v
             SOC Analyst
```

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Ubuntu 22.04 | Deployment environment |
| Python 3 | Log parsing and detection |
| Shuffle SOAR | Security orchestration and automation |
| Docker | Shuffle deployment |
| Docker Compose | Container management |
| JSON | Structured security event format |
| Requests | HTTP webhook communication |
| VirusTotal API | Optional IP reputation enrichment |

## 📂 Project Structure

```text
shuffle-incident-response/
│
├── logs/
│   └── auth.log
│
├── processed/
│   └── parsed_events.json
│
├── alerts/
│   ├── security_alerts.json
│   └── test_alert.json
│
├── scripts/
│   ├── log_parser.py
│   ├── detection_engine.py
│   ├── send_to_shuffle.py
│   └── run_pipeline.sh
│
├── requirements.txt
└── README.md
```

## ⚙️ Installation and Setup

### 1. Update Ubuntu

```bash
sudo apt update && sudo apt upgrade -y
```

### 2. Install dependencies

```bash
sudo apt install -y python3 python3-pip python3-venv git curl
```

### 3. Create project directory

```bash
mkdir -p ~/shuffle-incident-response
cd ~/shuffle-incident-response
```

### 4. Create Python virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### 5. Install Python dependencies

```bash
pip install requests
pip freeze > requirements.txt
```

### 6. Deploy Shuffle SOAR

Clone the official Shuffle repository:

```bash
cd /opt
sudo git clone https://github.com/Shuffle/Shuffle.git
cd /opt/Shuffle
```

Configure the environment variables in `.env` and deploy:

```bash
docker compose pull
docker compose up -d
```

Access the Shuffle dashboard:

```text
http://YOUR_UBUNTU_IP:3001
```

## 🔍 Project Implementation

### Module 1: Raw Log Ingestion

Collect Linux authentication logs from:

```text
/var/log/auth.log
```

Place the log file inside the project's `logs/` directory.

### Module 2: Python Log Parser

The Python parser extracts relevant authentication details:

- Timestamp
- Authentication event
- Username
- Source IP address
- Severity
- Log line number

Parsed events are converted into structured JSON.

### Module 3: Detection Engine

The detection engine analyzes authentication events and identifies repeated failed login attempts.

**Detection rule:**

- Event: Failed SSH authentication
- Threshold: 5 failed attempts
- Grouping: Source IP address
- Severity: HIGH

Example alert:

```json
{
  "alert_type": "SSH_BRUTE_FORCE",
  "source_ip": "192.168.1.50",
  "failed_attempts": 5,
  "severity": "HIGH",
  "status": "NEW"
}
```

### Module 4: Shuffle SOAR Integration

Detected alerts are forwarded to Shuffle through a webhook.

The Shuffle workflow can:

1. Receive security alerts.
2. Evaluate alert severity.
3. Extract suspicious source IP addresses.
4. Enrich public IP information using VirusTotal.
5. Generate incident notifications.
6. Notify the SOC analyst.

### Module 5: Automated Incident Response

The workflow supports automated security incident handling and notification.

Response actions can include:

- Security incident notification.
- Threat intelligence enrichment.
- Incident documentation.
- Analyst-approved IP blocking.

## ▶️ Execution

Activate the virtual environment:

```bash
source venv/bin/activate
```

Run the log parser:

```bash
python scripts/log_parser.py logs/auth.log
```

Run the detection engine:

```bash
python scripts/detection_engine.py
```

Forward alerts to Shuffle:

```bash
python scripts/send_to_shuffle.py
```

Execute the complete pipeline:

```bash
chmod +x scripts/run_pipeline.sh
./scripts/run_pipeline.sh
```

## 🧪 Testing and Validation

The project can be tested using sample Linux authentication logs containing:

- Multiple failed SSH login attempts.
- Successful authentication events.
- Invalid username attempts.
- Different source IP addresses.

**Expected results:**

- Raw logs are parsed successfully.
- Authentication events are normalized into JSON.
- Repeated failed login attempts are identified.
- Security alerts are generated.
- Alerts are forwarded to Shuffle.
- Shuffle workflow executions can be reviewed in the dashboard.

## 🔐 Security Considerations

- Use only authorized log files and systems.
- Protect Shuffle webhook URLs.
- Store API credentials securely.
- Avoid uploading sensitive production logs to public services.
- Validate threat intelligence results before taking action.
- Require analyst approval before blocking IP addresses.

## 🚀 Future Enhancements

- Web-based raw log upload interface.
- Automatic monitoring of log directories.
- Real-time log processing.
- Timestamp-based brute-force detection.
- Support for Apache, Nginx and firewall logs.
- Windows Event Log integration.
- Advanced detection rules for suspicious authentication activity.
- Threat intelligence enrichment.
- Automated incident reporting dashboard.
- Analyst-approved firewall response integration.

## 🎓 Skills Demonstrated

- Security Operations Center (SOC)
- Security Log Analysis
- Linux Authentication Monitoring
- Python Scripting
- JSON Event Normalization
- Brute-Force Detection
- SOAR Automation
- Shuffle SOAR
- Webhook Integration
- Threat Intelligence
- Incident Response

## 👨‍💻 Author

**Pankaj Shinde**

Cybersecurity Analyst | SOC & Threat Analyst

GitHub: [ShindePankaj26](https://github.com/ShindePankaj26)

---

⭐ If you find this project useful, consider giving the repository a star.

**Disclaimer:** This project is developed for educational purposes and authorized cybersecurity lab environments. It is not a production-ready SIEM or incident response platform.