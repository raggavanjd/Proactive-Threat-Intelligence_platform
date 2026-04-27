# Proactive Threat Intelligence Platform

## Overview of my project
Proactive Threat Intelligence Platform is a hybrid Security Information and Event Management (SIEM) system designed to address the limitations of traditional SIEM solutions in detecting modern cyber threats, particularly living-off-the-land (LotL) attacks and stealthy lateral movement.

Unlike conventional agent-polling architectures that introduce blind windows of up to two minutes, this platform uses a native PowerShell streaming pipeline to capture kernel-level logs with approximately 150ms latency, enabling near real-time visibility.

## Key Features
- Real-time kernel-level log ingestion using PowerShell streaming
- Low-latency event capture (~150ms)
- Node.js rule engine for signature-based detection
- Python Isolation Forest model for anomaly detection
- Dynamic whitelisting to reduce benign noise
- Alert de-duplication to minimize analyst fatigue
- React dashboard for monitoring and rapid decision-making
- Microservices-based architecture supporting 500 events per second (EPS)

## Architecture
The platform combines two detection layers:

### Rule-Based Detection
A high-performance Node.js engine performs immediate signature matching for known threats.

### Behavioral Anomaly Detection
A Python-based Isolation Forest model identifies suspicious grey-area behaviors that may bypass static rules.

These components are decoupled through a microservices architecture to support scalable ingestion and analysis.

## Performance Results
Sandbox testing produced:

- Threat Detection Accuracy: 94.7%
- False Positive Rate (FPR): 7.9%
- Event Ingestion Throughput: 500 EPS
- Log Capture Latency: 150ms

This significantly improves upon conventional untuned SIEM systems, which can exhibit false positive rates near 40%.

## Tech Stack
- React
- Node.js
- Python
- PowerShell
- Machine Learning (Isolation Forest)
- MongoDB

## Project Goal
To provide an open-source, scalable, and intelligent SIEM alternative for organizations seeking real-time threat visibility without dependence on proprietary agents.

## Future Improvements
- Expanded behavioral models
- MITRE ATTACK mapping
- External threat intelligence integration
- Distributed scaling for higher EPS workloads
