# Incident Response - Potential Impossible Travel


<img width="1554" height="1029" alt="image" src="https://github.com/user-attachments/assets/0666dcb1-2b25-4fe1-a4c0-e681198f51e7" />


## 📌 Overview
This lab simulates a **Potential Impossible Travel** detection scenario using **Microsoft Sentinel**. The goal is to detect unusual logon behavior, such as a user logging in from multiple geographic regions within a short time period.  

This can indicate:  
- Account sharing (multiple users on one account)  
- Use of non-corporate VPNs  
- Possible account compromise  

---

## 🔍 Explanation
Whenever a user logs into **Azure** (via `SigninLogs`), the logs are forwarded into the **Log Analytics Workspace** connected to **Microsoft Sentinel**.  

We define an alert to trigger when:  
- A user logs into **more than one geographic region within 7 days**.  
- This doesn’t always mean compromise, but it gives analysts a chance to investigate.  

---

## ⚙️ Lab Steps

### Part 1: Create Alert Rule (Potential Impossible Travel)
1. Go to **Sentinel → Analytics → Scheduled Query Rule**  
2. Use the following **KQL query**:

```kql
// Locate Instances of Potential Impossible Travel
let TimePeriodThreshold = timespan(7d); // Change time window as needed
let NumberOfDifferentLocationsAllowed = 2;
SigninLogs
| where TimeGenerated > ago(TimePeriodThreshold)
| summarize Count = count() by UserPrincipalName, UserId,
          City = tostring(parse_json(LocationDetails).city),
          State = tostring(parse_json(LocationDetails).state),
          Country = tostring(parse_json(LocationDetails).countryOrRegion)
| project UserPrincipalName, UserId, City, State, Country
| summarize PotentialImpossibleTravelInstances = count() by UserPrincipalName, UserId
| where PotentialImpossibleTravelInstances > NumberOfDifferentLocationsAllowed

```

<img width="1479" height="610" alt="image" src="https://github.com/user-attachments/assets/a6c3f22c-1894-4cad-a029-8b72769d1573" /><br/><br/>


<img width="1453" height="671" alt="image" src="https://github.com/user-attachments/assets/4d4cc338-1c06-4ba9-87ea-c74d5a4fd8a4" />


## ⚙️ Configure the Analytics Rule

Once your query is good, create the **Schedule Query Rule in: Sentinel → Analytics → Schedule Query Rule**

- **Name**: Potential Impossible Travel  
- **Description**: Detects logins from multiple geographic regions in 7 days  
- **Run query every**: 4 hours  
- **Lookup data for last**: 5 hours  
- **Stop query after alert is generated**: Yes  

**Entity Mapping**:  
- Account → `UserId` and `UserPrincipalName`  

**Incident Creation**:  
- Automatically create an incident

<img width="1467" height="635" alt="image" src="https://github.com/user-attachments/assets/f10b545e-ea9c-48d2-9776-f4316dd21925" />
 
---

## 🚀 Part 2: Trigger Alert
- Create a new VM and log into [https://portal.azure.com](https://portal.azure.com)  
- This will generate a login from a different region.  

---

## 🔎 Part 3: Work the Incident (NIST 800-61 IR Lifecycle)

### 🔹 Preparation
- Roles, responsibilities, tools, and training documented.  

### 🔹 Detection & Analysis
- Incident observed in **Sentinel → Threat Management → Incidents**<br/><br/>

<img width="1488" height="710" alt="image" src="https://github.com/user-attachments/assets/161d63ca-89ae-4d84-ada7-f9fdfd7cf5a5" /><br/><br/>

- Identify and validate the incident. Observe the incident and assign it to yourself, set the status to Active. 

<img width="1463" height="777" alt="image" src="https://github.com/user-attachments/assets/6662e210-1566-4b14-8d10-14303fa71591" /><br/><br/>

- Investigate the Incident by Actions → Investigate (sometimes takes time for entities to appear)

<img width="1462" height="742" alt="image" src="https://github.com/user-attachments/assets/4ecc3809-b398-45f4-88b2-48f83bd61dcd" /><br/><br/>

- Example flagged accounts:

<img width="353" height="665" alt="image" src="https://github.com/user-attachments/assets/7afdae3e-ec6a-4141-9bbc-bd41d5dbf67e" /><br/><br/>

- Investigate with queries:

```kql

let TimePeriodThreshold = timespan(7d);
SigninLogs
| where TimeGenerated > ago(TimePeriodThreshold)
| where UserPrincipalName == "f680ed4b64f538420220e0c7ed5514a19d8df29e66ab47f212f6288b65a3adb9@lognpacific.com"
| project TimeGenerated, UserPrincipalName, UserId,
          City = tostring(parse_json(LocationDetails).city),
          State = tostring(parse_json(LocationDetails).state),
          Country = tostring(parse_json(LocationDetails).countryOrRegion)

  ```

<img width="1458" height="859" alt="image" src="https://github.com/user-attachments/assets/662e2ebd-5309-4816-8c9a-7357cfd0a91c" />

- Determine True Positive vs. False Positive by checking travel feasibility.

### 🔹 Containment, Eradication, Recovery

- If confirmed compromise:

- Disable account in Entra ID (Azure AD).

<img width="1434" height="805" alt="image" src="https://github.com/user-attachments/assets/4a39ccc5-193e-4b69-aaec-93a97bc6d7da" /><br/><br/>

<img width="747" height="325" alt="image" src="https://github.com/user-attachments/assets/f5390c71-d406-4b1c-9c9c-e0168fafcb99" />

- Contact user/manager.

- Pivot into AzureActivity logs for further activity.


```kql

AzureActivity
| where tostring(parse_json(Claims)["http://schemas.microsoft.com/identity/claims/objectidentifier"]) == "<azure user id>"

  ```
<br/><br/>

<img width="1453" height="860" alt="image" src="https://github.com/user-attachments/assets/b23b33cb-9bdb-4f45-a7f8-c2afe4ae7ca9" />


## 🔹 Post-Incident Activities

- Update policies (e.g., geo-fencing restrictions).

- Document lessons learned.

## 🔹 Closure

- Close out the Incident within Sentinel as a “Benign Positive” (or whatever it was in your case)

- Close in Sentinel.

<img width="1465" height="478" alt="image" src="https://github.com/user-attachments/assets/b16b34bb-1662-49d2-a954-6fcbae7ff571" />

## 🧩 MITRE ATT&CK Mapping

Tactic (Goal)	Technique(s)
Initial Access	T1078 - Valid Accounts

Defense Evasion	T1568.002 - Dynamic Resolution: Domain Generation Algorithms

Credential Access	T1110 - Brute Force
 (potentially if multiple regions indicate account sharing)
Persistence	T1078.004 - Cloud Accounts

## ✅ Key Takeaways

- Impossible Travel detection helps identify suspicious logins across regions.

- Not every alert is a True Positive—analyst investigation is crucial.

- Following the NIST IR Lifecycle ensures structured incident handling.

- Mapping to MITRE ATT&CK helps align detection with real-world adversary techniques.
