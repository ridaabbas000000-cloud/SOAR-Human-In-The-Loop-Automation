


# Human-in-the-Loop SOAR Automation for Security Incident Response

AI-assisted SOAR incident response playbook developed using Tines 3B, integrating LimaCharlie EDR, VirusTotal, Slack, Gmail and ServiceNow. The workflow combines AI-assisted workflow development with Human-in-the-Loop analyst approval, controlled endpoint containment and automated incident ticket management.

![SOAR](https://img.shields.io/badge/Domain-SOC%20Automation-blue)
![EDR](https://img.shields.io/badge/EDR-LimaCharlie-green)
![SOAR Platform](https://img.shields.io/badge/SOAR-Tines-purple)
![ITSM](https://img.shields.io/badge/ITSM-ServiceNow-brightgreen)

---

## 📌 Overview

This project demonstrates a Human-in-the-Loop Security Orchestration, Automation and Response (SOAR) workflow.

When a Windows endpoint executes LaZagne, a credential-dumping tool, LimaCharlie detects the activity and sends an alert to the SOAR workflow.

The workflow performs file hash reputation enrichment using VirusTotal, sends notifications through Slack and Gmail, and presents an approval page where an analyst decides whether containment should proceed.

Two response paths were implemented and successfully tested:

- **YES – Approve:** The workflow requests endpoint network isolation and process termination through the LimaCharlie API. A ServiceNow incident ticket is created.
- **NO – Reject:** No containment action is performed. The alert is routed for manual investigation, and a ServiceNow incident ticket is created.

Both paths demonstrate analyst-controlled incident response.
## 🤖 AI-Assisted Workflow Development

Tines 3B was used to assist in developing the SOAR workflow through AI-assisted workflow building.

The workflow integrates multiple security tools to support automated incident response, including endpoint detection, threat intelligence enrichment, security notifications and incident management.

Human-in-the-Loop controls were implemented to ensure that critical response actions remain under analyst supervision. Before endpoint containment, the analyst reviews the alert and explicitly approves or rejects the proposed action.

This approach combines AI-assisted workflow development, security automation and human decision-making rather than allowing response actions to execute without analyst approval.
---

## 🎯 Project Objectives

- Build a SOAR workflow using Tines.
- Integrate LimaCharlie EDR for endpoint detection.
- Detect LaZagne execution using a custom Detection and Response rule.
- Enrich file hash information using VirusTotal.
- Send security notifications through Slack and Gmail.
- Implement Human-in-the-Loop analyst approval.
- Test both YES and NO response paths.
- Request endpoint isolation and process termination through the LimaCharlie API.
- Create ServiceNow incident tickets for both paths.
- Demonstrate automated response and manual investigation workflows.

---

## 🛠️ Tools & Technologies

| Tool | Purpose |
|---|---|
| Tines 3B | AI-assisted workflow development and SOAR orchestration |
| LimaCharlie | Endpoint Detection and Response |
| VirusTotal | File hash reputation enrichment |
| Slack | Security alert notifications |
| Gmail | Email notifications |
| ServiceNow | Incident ticket management |
| Windows Server 2022 | Lab endpoint |
| YAML | LimaCharlie Detection and Response rule |

---

## 🗺️ Architecture & Workflow

The end-to-end incident response playbook is orchestrated through Tines 3B, connecting endpoint detection, threat intelligence enrichment, analyst decision-making and incident management.

### SOAR Architecture

<img width="928" alt="SOAR Architecture" src="https://github.com/user-attachments/assets/e7050635-07d9-45fe-874a-225020272bbe" />

### Workflow

`LaZagne Execution`
↓
`LimaCharlie Detection`
↓
`Tines SOAR Workflow`
↓
`VirusTotal Hash Enrichment`
↓
`Slack & Gmail Notifications`
↓
`Analyst Approval (YES / NO)`
↓
`Response Action`
↓
`ServiceNow Incident Ticket`

---

## ⚙️ How the Workflow Works

### 1. Detection

LimaCharlie monitors endpoint activity and triggers a custom Detection and Response rule when LaZagne execution is identified.

### 2. Threat Intelligence Enrichment

The detected file hash is submitted to VirusTotal for reputation checking.

### 3. SOC Notifications

Tines sends notifications through Slack and Gmail containing detection information, VirusTotal results and an analyst approval link.

### 4. Human-in-the-Loop Approval

The analyst reviews the alert and chooses:

- YES – Approve containment.
- NO – Reject containment and route for manual investigation.

### 5. Response

The workflow executes the appropriate response path.

| Decision | Workflow Action | ServiceNow |
|---|---|---|
| YES | Requests endpoint isolation and process termination | Incident ticket created |
| NO | No containment; manual investigation | Incident ticket created |

---

## 🛡️ Detection Engineering – LimaCharlie D&R Rule

A custom Detection and Response rule was created in LimaCharlie to identify LaZagne execution.

The rule evaluates Windows process creation events using:

- Process file path.
- Command-line parameters.
- Known file hash.

When matching activity is detected, the rule generates a detection report and adds a tracking tag to the sensor.

### LimaCharlie D&R Rule (YAML)

```yaml
# Detect Rule Logic
detect:
  events:
    - NEW_PROCESS
    - EXISTING_PROCESS
  op: and
  rules:
    - op: is windows
    - op: or
      rules:
        - case sensitive: false
          op: ends with
          path: event/FILE_PATH
          value: lazagne.exe
        - case sensitive: false
          op: ends with
          path: event/COMMAND_LINE
          value: all
        - case sensitive: false
          op: contains
          path: event/COMMAND_LINE
          value: lazagne
        - case sensitive: false
          op: is
          path: event/HASH
          value: '3cc5ee93a9ba1fc57389705283b760c8bd61f35e9398bbfa3210e2becf6d4b05'

# Response Rule Logic
respond:
  - action: report
    name: MyDFIR - HackTool - Lazagne (SOAR-EDR)
  - action: add tag
    tag: saved credential stealer
```

---

## 🖼️ Project Demonstration & Evidence

### 1. Detection in LimaCharlie

LaZagne execution was detected by the custom D&R rule.

<img width="1868" alt="LimaCharlie Detection" src="https://github.com/user-attachments/assets/e8e25dc4-61b6-45ce-90cd-a0c85d7aa0f3" />

### 2. Slack and Gmail Notifications

The workflow sends notifications containing detection information, VirusTotal results and the analyst approval link.

**Gmail Notification**

<img width="1511" alt="Gmail Notification" src="https://github.com/user-attachments/assets/27342f54-d063-491c-a1f8-6b28a2c11567" />

**Slack Notification**

<img width="1279" alt="Slack Notification" src="https://github.com/user-attachments/assets/a7e96962-22b0-48f0-b04e-b60aebb4a428" />

### 3. Analyst Approval – Human-in-the-Loop

The analyst receives an approval page with YES and NO options.

<img width="1619" alt="Analyst Approval Page" src="https://github.com/user-attachments/assets/fc505f8e-2148-460a-b754-c4c7762c6f07" />

### 4. YES Path – Endpoint Isolation

When the analyst selects YES:

- The workflow proceeds with the approved response.
- LimaCharlie API requests endpoint network isolation.
- Process termination is requested.
- A ServiceNow incident ticket is created.

<img width="1283" alt="Endpoint Isolation" src="https://github.com/user-attachments/assets/bca52bb5-e832-4711-af71-097ae4c6a5e1" />

### 5. ServiceNow Incident Tickets

ServiceNow tickets are created for both approval paths.

**Approved Response – YES Path**

<img width="1886" alt="ServiceNow Approved Response Ticket" src="https://github.com/user-attachments/assets/125ee604-b1e4-47cf-97bd-20928466524e" />

**ServiceNow Ticket Details**

<img width="1748" alt="ServiceNow Ticket Details" src="https://github.com/user-attachments/assets/47bd1d8a-41f6-4513-b124-92813c64686f" />

### 6. NO Path – Manual Investigation

When the analyst selects NO:

- No endpoint containment action is performed.
- The alert is routed for manual investigation.
- A ServiceNow ticket is created.
- The ticket remains In Progress with a work note indicating that manual investigation is ongoing.

<img width="1744" alt="ServiceNow Manual Investigation Ticket" src="https://github.com/user-attachments/assets/81d0fb1f-6763-4178-af4e-b01d7a9a786c" />

---

## 🧪 Testing & Validation

Both Human-in-the-Loop response paths were successfully tested.

| Test | Analyst Decision | Expected Behaviour | Result |
|---|---|---|---|
| Test 1 | NO | No containment; create ServiceNow ticket for manual investigation | Successfully tested |
| Test 2 | YES | Request endpoint isolation and process termination; create ServiceNow ticket | Successfully tested |

The two paths demonstrate the difference between analyst-approved automated response and manual investigation.

---

## 🎯 MITRE ATT&CK Mapping

| Tactic | Technique | ID |
|---|---|---|
| Credential Access | Credentials from Password Stores | T1555 |
| Credential Access | Credentials from Web Browsers | T1555.003 |

---

## 🛠️ Setup

> Lab use only. Never run credential-dumping tools on machines you do not own.

### Prerequisites

- A Windows VM for the endpoint.
- LimaCharlie account.
- VirusTotal account.
- Slack workspace.
- Gmail account.
- ServiceNow developer instance.
- Tines SOAR platform account.

### 1. Endpoint Setup

1. Launch the Windows VM.
2. Configure a corporate-style hostname.
3. Allow RDP (TCP 3389) only from your own IP.

### 2. LimaCharlie EDR Setup

1. Create a LimaCharlie organization.
2. Generate an installation key.
3. Install the sensor on the Windows VM.
4. Confirm the sensor appears online.
5. Create a D&R rule to detect LaZagne execution.
6. Confirm that a detection appears when the tool is executed in the lab.

### 3. SOAR Platform Connections

Configure the required integrations in the platform's connection store.

| Service | Requirement |
|---|---|
| LimaCharlie | Organization ID and API key with required sensor permissions |
| VirusTotal | API key |
| Slack | Bot app with `chat:write` permission |
| Gmail | SMTP configuration with Google app password |
| ServiceNow | OAuth application and integration user with required permissions |

Keep API keys, passwords and webhook URLs out of workflow code and GitHub.

### 4. Workflow Configuration

Build the workflow with the following stages:

1. Receive LimaCharlie detection alert.
2. Perform VirusTotal hash lookup.
3. Send Slack notification.
4. Send Gmail notification.
5. Present analyst approval page.
6. Execute the selected response path.
7. Create ServiceNow incident ticket.

### 5. Connect LimaCharlie to the SOAR Workflow

1. Copy the live webhook URL from the workflow's alert-receiving step.
2. In LimaCharlie, configure an Output using the Detections stream.
3. Select the Webhook destination.
4. Configure the workflow webhook URL.
5. Treat the webhook URL as a secret.

### 6. Test the Workflow

1. Execute the test scenario on the authorised lab endpoint.
2. Confirm the detection in LimaCharlie.
3. Check Slack and Gmail notifications.
4. Open the analyst approval page.
5. Select NO and verify that no containment is performed.
6. Verify that a ServiceNow ticket is created for manual investigation.
7. Run the test again and select YES.
8. Verify the endpoint isolation and process termination requests.
9. Verify the corresponding ServiceNow ticket.

### 7. Cleanup

- Release the isolated endpoint using LimaCharlie Network Isolation → Rejoin Network.
- Close the test tickets in ServiceNow when appropriate.
- Stop or terminate the lab VM.
- Revoke temporary credentials and API keys when no longer needed.

---

## 📚 Key Learnings

- SOAR workflow design and orchestration.
- LimaCharlie endpoint detection.
- Custom Detection and Response rule development.
- VirusTotal file hash enrichment.
- Slack and Gmail alert integration.
- Human-in-the-Loop approval workflows.
- Conditional response automation.
- Endpoint isolation and process termination requests.
- ServiceNow incident creation.
- Manual investigation workflows.
- SOC incident response and escalation.
- Integration of EDR, threat intelligence and ITSM platforms.

---

## 📄 Project Documentation

The repository includes the incident report documenting the workflow and investigation.

**Incident Report:**

[Incident Report – INC0010003.pdf](Incident%20Report%20INC0010003.pdf)

---

## ⚠️ Disclaimer

This project was developed for educational and cybersecurity lab purposes.

Attack activity and workflow testing were conducted in a controlled lab environment. LaZagne is a credential-dumping tool and should only be used in authorised testing environments.

The project demonstrates detection, threat enrichment, analyst approval, response orchestration and incident ticket management. It does not represent production SOC operations.

---

## 👩‍💻 Author

**Rida Abbas**

Aspiring SOC Analyst | Cybersecurity

[GitHub Profile](https://github.com/ridaabbas000000-cloud)
