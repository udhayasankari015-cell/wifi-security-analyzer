# Wi-Fi Security Analyzer

## 🔐 Overview

Wi-Fi Security Analyzer is a Python-based cybersecurity tool designed to analyze wireless network security configurations.

The system scans wireless network information, analyzes security settings, detects potential vulnerabilities, calculates a security score, and presents the results through an interactive Streamlit dashboard.

This project was developed as part of a cybersecurity hackathon.

---

## 🎯 Objectives

The main objectives of the project are:

- Analyze Wi-Fi network security configurations
- Identify potentially insecure wireless configurations
- Detect open networks
- Detect weak TKIP encryption
- Evaluate signal quality
- Identify 2.4 GHz and 5 GHz networks
- Calculate a security score
- Classify networks based on security strength
- Present results through an interactive dashboard
- Generate analysis results for reporting

---

## ✨ Key Features

### 📡 Wi-Fi Network Analysis

The analyzer processes wireless network information including:

- SSID
- BSSID
- Channel
- Frequency
- Signal strength
- Security type
- Cipher

### 🛡️ Vulnerability Detection

The current prototype detects:

- Open Wi-Fi networks
- Weak TKIP encryption
- Hidden SSID configuration

Each detected issue is assigned a severity and recommendation.

### 📊 Security Scoring

Each network receives a security score based on detected vulnerabilities.

Example:

- Strong configuration → Higher score
- Detected vulnerability → Score deduction

### 📶 Signal Analysis

The system classifies signal strength into categories such as:

- Excellent
- Good
- Fair
- Weak

### 📡 Frequency Band Detection

The analyzer identifies:

- 2.4 GHz
- 5 GHz

### 📈 Interactive Dashboard

The Streamlit dashboard provides:

- Network overview
- Security scores
- Vulnerability information
- Signal analysis
- Security distribution charts
- Frequency-band charts
- Network inspection
- Reports

---

## 🏗️ Project Architecture

```text
Wi-Fi Scan Data
       │
       ▼
   Scanner
       │
       ▼
     Parser
       │
       ▼
Security Analyzer
       │
       ├───────────────┐
       ▼               ▼
Vulnerability      Fingerprint
 Detection          Analysis
       │               │
       └───────┬───────┘
               ▼
        Security Scoring
               │
               ▼
       Analysis Results
               │
               ▼
      Streamlit Dashboard