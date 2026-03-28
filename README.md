<div align="center">

<!-- Banner -->
<img src="https://capsule-render.vercel.app/api?type=waving&color=0:10b981,100:6366f1&height=200&section=header&text=Threat%20Intelligence%20Dashboard&fontSize=35&fontColor=ffffff"/>

<br/>

# 🛡️ SkylaB Threat Intelligence Engine  
### Multi-Source IP Risk Analysis System  
**“Analyze threats — before they analyze you.”**

![Python](https://img.shields.io/badge/Python-3.10-blue)
![Flask](https://img.shields.io/badge/Flask-WebApp-black)
![API](https://img.shields.io/badge/APIs-AbuseIPDB%20%7C%20OTX-orange)
![Status](https://img.shields.io/badge/Status-Production%20Ready-green)
![Security](https://img.shields.io/badge/Focus-Cybersecurity-red)

</div>

## 🚀 Overview

SkylaB Threat Intelligence Dashboard is a real-world cybersecurity tool that analyzes IP addresses using **multiple threat intelligence sources**.

It transforms raw API data into **clear, explainable risk decisions**.

## ✨ Key Features

- 🔍 Multi-source threat analysis (AbuseIPDB + OTX)  
- 🧠 Intelligent risk classification (LOW / MEDIUM / HIGH)  
- 📊 Explanation-driven results (not just scores)  
- ⚡ Optimized performance using caching  
- 🛡️ Input validation and error handling  
- 💡 Real-time interactive UI (glass + animated UX)  


## 🧠 Architecture

User Input (IP)
↓
Flask Backend
↓
AbuseIPDB API  → Abuse Score + Reports
AlienVault OTX → Threat Pulses
↓
Risk Engine (Multi-factor Logic)
↓
Structured Output + Explanation
↓
Interactive UI Display


## 📊 Risk Engine Logic

| Condition | Risk |
|----------|------|
| High score OR many reports OR high pulses | 🔴 HIGH |
| Moderate indicators | 🟡 MEDIUM |
| Clean signals | 🟢 LOW |


## 📦 Project Structure
threat-intel-dashboard/
│
├── app.py
├── templates/
│ └── index.html
├── static/
├── README.md
├── .env (ignored)
├── .gitignore



## ⚙️ Installation

```bash
pip install flask requests python-dotenv

Run Project
python app.py
```

Environment Setup

Create .env file:

ABUSE_API_KEY=your_api_key_here


