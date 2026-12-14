# Cost Guardrails and Attack Detection on Google Cloud

Detecting a compromised cloud identity before the bill does: budget alerts, audit-log detections mapped to MITRE ATT&CK, a simulated attack, and a full investigation and containment.

## Results at a glance

| Measure | Result |
| --- | --- |
| Detections built | 4 log-based alert policies, mapped to MITRE ATT&CK |
| Attacker actions simulated | VM launch in a foreign region, Owner grant, log sink tampering, service account key creation |
| Time to detect | About 1 minute from attacker action to first alert email |
| Time to contain | About 4 minutes from first alert to both malicious VMs deleted |
| Preventive control verified | Organization policy blocked service account key creation; the blocked attempt was still logged and alerted |
| Cost | Under $1 of free trial credit |

## The problem

Business owners usually learn about a cloud bill spike when the invoice arrives. The most common cause of a sudden spike is a compromised identity used to launch crypto-mining servers, often in a region the company never uses. Billing data lags by hours, so by the time cost alerts fire, the attacker has been running for a while.

This project layers cost guardrails with near-real-time detection on the actions an attacker takes **before** the bill moves.

## Architecture

```text
Attacker actions
      |
      v
Cloud Audit Logs (Admin Activity, always on)
      |
      +--> Log-based alert policies --> Email channel (lab-security-alerts)
      |
      +--> Log-based metrics --> Monitoring dashboard
      |
Cloud Billing budget ($10, alerts at 50/90/100% actual + 100% forecast) --> Email
Cost anomaly detection (Billing) --> Email
```

| Layer | Catches | Service |
| --- | --- | --- |
| Budget alerts | Spend crossing a threshold | Cloud Billing budgets |
| Anomaly detection | Spend unusual for this project | Cloud Billing anomalies |
| Audit logs | Every admin action: who, what, when, from where | Cloud Audit Logs |
| Detections | Risky actions within minutes | Log-based alert policies in Cloud Monitoring |
| Dashboard | One screen for alerts, counts and recent admin activity | Cloud Monitoring dashboard |

## Detections

| Alert | Severity | Query | MITRE ATT&CK |
| --- | --- | --- | --- |
| `vm_outside_home_region` | Critical | `protoPayload.methodName:"compute.instances.insert" AND NOT protoPayload.resourceName:"us-central1"` | T1496 Resource Hijacking |
| `owner_granted` | Critical | `protoPayload.methodName="SetIamPolicy" AND protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner" AND protoPayload.serviceData.policyDelta.bindingDeltas.action="ADD"` | T1098.003 Additional Cloud Roles |
| `logging_tampered` | Critical | `protoPayload.methodName:("DeleteSink" OR "UpdateSink" OR "DeleteBucket" OR "UpdateBucket")` | T1562.008 Disable or Modify Cloud Logs |
| `sa_key_created` | Error | `protoPayload.methodName="google.iam.admin.v1.CreateServiceAccountKey"` | T1098.001 Additional Cloud Credentials |

Each alert includes a short response playbook in its documentation field, so whoever receives it knows the first three steps.

## Attack simulation

**Scenario:** a developer created an over-privileged service account (`compute.instanceAdmin.v1`). An attacker gained the ability to act as it and launched a server in Asia, then tried to escalate privileges, tamper with logging and create a long-lived key.

**Design choices for safety:** smallest VM type (e2-micro), no external IP, no attached service account, deleted within minutes.

1. Tried to create a service account key. **Blocked** by the organization policy `iam.disableServiceAccountKeyCreation`.
2. Because keys were blocked, simulated the next likely path: **service account impersonation** using short-lived tokens.
3. Launched `cryptominer-test` in `asia-east1-b` as the service account.
4. Granted and removed the Owner role.
5. Created and deleted a log sink.

## Timeline (AST, December 14, 2026)

| Time | Event |
| --- | --- |
| 11:53:44 | Service account key creation **blocked by policy**, attempt recorded in audit logs |
| 11:58:05 | `GenerateAccessToken`: impersonation of the service account begins |
| 11:58:08 | `cryptominer-test` launched in `asia-east1-b` |
| 11:59 | Owner role granted and removed; log sink created and deleted |
| 12:00 to 12:30 | Metric-based alerts did not fire; investigation and switch to log-based alerts (see Lessons learned) |
| ~12:35 to 12:37 | Second attack round: `cryptominer-test2`, Owner grant, sink tampering, blocked key attempt |
| 12:36 | **First alert email received** |
| 12:37 | Last alert email received; all four detections fired |
| 12:39:04 | Containment started: deletion of both VMs requested |
| 12:40:54 | **Containment complete:** both VMs deleted |
| After 12:41 | Impersonation rights removed, compute role removed, service account deleted |

## Investigation

Filtering Logs Explorer on the attacker identity showed every action it took, with time, method and resource. The key finding: even though the VM was launched **as the service account**, the `GenerateAccessToken` event and the `serviceAccountDelegationInfo` field reveal **which human identity** impersonated it. Attackers hiding behind a service account still leave the real user in the audit trail.

## Lessons learned

1. **Secure defaults work, and detection still matters.** Google's organization policy blocked service account key creation. The `sa_key_created` alert still fired on the blocked attempt, which is valuable signal: someone tried.
2. **Metric-based alerting was unreliable for sparse security events.** The first four alerts used log-based metrics with metric threshold policies. The audit logs captured every attacker action, but the metric alerts never fired. I confirmed the events existed with `gcloud logging read`, then rebuilt the detections as log-based alert policies, which match each audit event directly. All four fired within about a minute.
3. **Budget scope matters.** I excluded promotional and free tier credits from the budget so it tracks gross usage. Otherwise credits hide a runaway resource until they run out.
4. **Alerts, not hard caps.** I chose budget alerts over a spend cap, because a cap can shut down production services. Alerts let a person decide.

## Limits

- Billing data lags by hours; the audit-log detections are the fast layer.
- Budgets alert but do not stop spending.
- Detection depends on Admin Activity audit logs, which cannot be disabled; Data Access logs were not enabled in this lab.
- Region detection assumes a single home region (`us-central1`).

## Screenshots

![Dashboard after the attack](09b-dashboard-after.png)


| File | Shows |
| --- | --- |
| [01-budget.png](01-budget.png) | $10 budget with four alert thresholds |
| [02-alert-channel.png](02-alert-channel.png) | Email notification channel |
| [03-credits.png](03-credits.png) | Free trial credit and end date |
| [04-audit-log.png](04-audit-log.png) | First audit log entry with who, what and from where |
| [05-log-based-metrics.png](05-log-based-metrics.png) | The four log-based metrics |
| [06-alert-policies.png](06-alert-policies.png) | Original metric-based alert policies |
| [06b-alert-policies-log-based.png](06b-alert-policies-log-based.png) | Log-based alert policies added after troubleshooting |
| [07-dashboard-before.png](07-dashboard-before.png) | Dashboard before the attack |
| [08-attack-commands.png](08-attack-commands.png) | Attack commands and output |
| [09-alert-emails.png](09-alert-emails.png) | Alert emails received |
| [09b-dashboard-after.png](09b-dashboard-after.png) | Dashboard after the attack |
| [10-investigation.png](10-investigation.png) | Full attack timeline in Logs Explorer |
| [11-containment.png](11-containment.png) | VMs deleted, impersonation removed, service account deleted |

All screenshots have project IDs, project numbers and email addresses redacted.

## Tools

Google Cloud: Cloud Audit Logs, Logs Explorer, log-based metrics, Cloud Monitoring alert policies and dashboards, Cloud Billing budgets and anomaly detection, IAM, organization policies, Compute Engine, Cloud Shell, gcloud CLI.
