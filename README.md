# C2 Beaconing Detection & Behavioural Analysis – Microsoft Sentinel

## 🎯 Lab Objective

This lab simulates command-and-control (C2) beaconing behaviour on a Linux host and focuses on detecting low-and-slow attacker communication using Microsoft Sentinel.

The objective was to identify **periodic outbound activity patterns** that indicate potential compromise, rather than relying on traditional event-based alerting.

---

## 🧠 Investigation Focus

This investigation focuses on detecting **stealthy post-compromise behaviour**, where attackers maintain communication with external infrastructure.

Key areas include:

- Identification of repeated outbound network activity  
- Detection of consistent time-based communication intervals  
- Behavioural analysis of low-noise attacker activity  
- Differentiation between human-driven and automated processes  

This reflects real-world threat hunting scenarios where attackers deliberately avoid noisy actions.

---

## 🧪 Simulated Attack Scenario

A compromised Linux host was used to simulate beaconing behaviour through controlled outbound HTTP requests.

The attacker simulation included:

- Repeated outbound HTTP requests to an external domain  
- Fixed time interval communication (~20 seconds)  
- Silent execution to reduce visibility  
- Logging manipulation using system logging utilities  

This behaviour was designed to replicate **automated beaconing commonly seen in C2 frameworks and malware.**

---

## 🛰️ Detection Engineering Approach

Detection focused on identifying **patterns over time**, rather than isolated events.

Key signals analysed:

- Repeated log entries indicating outbound communication  
- Frequency of execution within a defined timeframe  
- Consistency of time intervals between events  
- Behavioural clustering of similar activity  

This approach improves detection of stealthy threats that bypass traditional rule-based alerts.

---

## 🔎 Investigation Methodology

### Pattern Identification

- Queried Syslog data for repeated beacon-related activity  
- Identified high-frequency log patterns within short time windows  

### Temporal Analysis

- Calculated time differences between consecutive events  
- Identified consistent ~20-second intervals  

### Behavioural Classification

- Distinguished automated behaviour from human-driven activity  
- Classified activity as potential beaconing based on timing consistency  

---

## ⏱️ Behavioural Findings

- Repeated outbound activity observed within short intervals  
- Average interval: ~20 seconds  
- Minimal variation between executions (high consistency)  
- Activity persisted over multiple execution cycles  

This pattern is consistent with:

> **Automated beaconing behaviour used by compromised hosts communicating with external infrastructure**

---

## 🚨 Incident Assessment

The activity was classified as **highly suspicious** due to:

- Consistent, automated communication pattern  
- Lack of user interaction  
- Regular interval execution  
- Behaviour aligned with known C2 techniques  

This indicates a strong likelihood of:

- Malware beaconing  
- Remote command-and-control communication  
- Persistent attacker presence  

---

## 📊 Skills Demonstrated

- Threat hunting and behavioural analysis  
- Detection of C2 beaconing patterns  
- Temporal analysis using KQL  
- Detection engineering and query optimisation  
- Identification of low-and-slow attacker techniques  

---

## 📌 MITRE ATT&CK Techniques Observed

- T1071 – Application Layer Protocol  
- T1105 – Ingress Tool Transfer (conceptual)  
- T1041 – Exfiltration Over C2 Channel  
- T1070 – Indicator Removal (simulated stealth behaviour)  

---

## 🔬 Detection Query (KQL)

```kql
Syslog
| where TimeGenerated > ago(10m)
| where SyslogMessage has "beacon_test"
| sort by Computer, TimeGenerated asc
| extend TimeDiff = TimeGenerated - prev(TimeGenerated)
| summarize 
    Count = count(),
    AvgInterval = avg(TimeDiff),
    MinInterval = min(TimeDiff),
    MaxInterval = max(TimeDiff)
by Computer
| where Count > 5
```

---

## 🧠 SOC Analyst Reflection

This investigation demonstrated how attackers can maintain persistence through **low-noise, time-based communication patterns** that are difficult to detect using traditional alerting.

It reinforced the importance of:

- Temporal analysis  
- Behavioural pattern recognition  
- Correlation of repeated events over time  

Detecting beaconing activity requires a shift from event-based monitoring to **pattern-based detection engineering**, which is critical in modern SOC environments.
