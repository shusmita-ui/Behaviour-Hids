# 🛡️ Behavior-Based Host Intrusion Detection System (HIDS)

## 📌 Project Overview
This project implements a **Behavior-Based Host Intrusion Detection System (HIDS)** using Python on Linux.  
It continuously monitors system activities and detects **abnormal behavior** such as high CPU usage, suspicious execution paths, and unauthorized privilege escalation.

Unlike signature-based security tools, this IDS focuses on **behavioral analysis**, which allows it to detect unknown or zero-day threats based on anomalies.

---

## 🎯 Objectives
- Monitor real-time system processes on a Linux host  
- Detect suspicious or abnormal behavior automatically  
- Generate security alerts with severity levels  
- Log detected events for further analysis  

---

## 🔍 Key Features
- Continuous monitoring of running processes  
- Detection of:
  - High CPU usage  
  - Execution from suspicious directories (`/tmp`, `/var/tmp`)  
  - Unexpected root-level processes  
- Rule-based behavioral analysis  
- Automatic alert generation with timestamps  
- Lightweight and easy to extend  

---

## 🧰 Technologies Used
- **Operating System:** Linux (Ubuntu / Kali Linux)  
- **Programming Language:** Python 3  
- **Libraries:**  
  - `psutil` – for system and process monitoring  

---

## 🏗️ Project Structure
behavior_hids/
├── monitor.py # Main IDS monitoring script
├── rules.json # Behavior rules and thresholds
├── README.md # Project documentation

---

## ⚙️ How It Works
1. The IDS continuously scans all running processes on the host.
2. Each process is evaluated against predefined behavioral rules.
3. If abnormal behavior is detected, an alert is generated.
4. Alerts are displayed in real time and written to a log file.

This simulates how **enterprise HIDS / EDR agents** detect suspicious activities.

---
