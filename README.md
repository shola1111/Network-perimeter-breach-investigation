# Network Perimeter Breach Investigation (SOC Lab)

Scenario

Intech Corp, a mid-sized financial services company, recently deployed a new firewall and Intrusion Detection System (IDS) to monitor their network perimeter. Over the past month, the SOC team noticed abnormal traffic patterns but was overwhelmed and missed deeper analysis.

As the security analyst assigned to the case, I was tasked with reviewing one month of perimeter logs to determine the adversary's techniques, confirm whether they breached the perimeter, and map the full scope of the incident.

Logs Provided

The investigation was based on three raw log files:

1. firewall.log: Captured network traffic, allowed/blocked connections, and port activity.
2. vpn_auth.log: Authentication logs for the VPN, showing successful and failed login attempts.
3. ids_alerts.log: Intrusion Detection System alerts showing triggered signatures.

Screenshot: ![Scenario Overview](screenshots/01-scenario.png)

---

Phase 1: Manual Log Analysis (Command-Line)

Before utilizing a SIEM, I performed a manual forensic analysis using Linux command-line tools (grep, cut, sort, uniq) to parse the raw data and hunt for anomalies.

1. Baseline Traffic Inspection

I first used head to understand the structure of the firewall.log file. I observed the timestamps, source/destination IPs, ports, and whether traffic was ALLOWed or BLOCKed.

· Command: head firewall.log
· Screenshot: ![Baseline Traffic](screenshots/02-baseline-traffic.png)

2. Identifying Reconnaissance (Port Scans)

To find the attacker, I filtered for blocked traffic, extracted the source IP, and counted the number of blocked events per day to find anomalies.

· Command: cat firewall.log | grep "BLOCK" | cut -d ' ' -f 5 | cut -d ' ' -f 1 | sort -nr | uniq -c
· Finding: I identified a massive spike in blocked connections targeting 203.0.113.45 on August 28th, 2025. This indicated an active port scan.
· Screenshot: ![Firewall Scan](screenshots/03-firewall-scan.png)

3. Confirming the Breach (VPN Auth)

I pivoted to the vpn_auth.log file to see if the attacker attempted to log in. I filtered for the attacker's IP and extracted the targeted usernames.

· Command: cat vpn_auth.log | grep "203.0.113.45" | cut -d ' ' -f 3 | sort -nr | uniq -c
· Finding: I observed a brute-force attack against multiple users (alice, bob, jsmith, svc_backup). Crucially, I found a SUCCESS log for the user alice.
· Screenshot: ![VPN Brute Force](screenshots/04-vpn-bruteforce.png)

4. Tracking Internal Movement

By correlating the successful VPN login with the firewall logs, I discovered the attacker was assigned the internal VPN IP 10.8.0.23. I filtered the firewall logs to see what they were doing internally.

· Command: cat firewall.log | grep "10.8.0.23" | grep "ALLOW" | head
· Finding: Confirmed active traffic from the attacker's public IP to the internal VPN IP.
· Screenshot: ![Internal Pivot](screenshots/05-internal-pivot.png)

5. Detecting Exploitation & C2 Beaconing

I analyzed the ids_alerts.log file to see what the attacker did once inside. I searched for the internal VPN IP (10.8.0.23) and the internal web server (10.0.0.60).

· Command: cat ids_alerts.log | grep "10.8.0.23"
· Finding: The IDS flagged Possible SSH Brute Force and Possible MS-SMB Lateral Movement, proving the attacker was trying to move deeper into the network.
· Screenshot: ![IDS Alerts](screenshots/06-ids-alerts.png)

6. Scoping the Breach & Data Exfiltration

To see how widespread the infection was, I checked other internal hosts (10.0.0.50 and 10.0.0.51). I also filtered for large HTTP POST requests.

· Command: cat ids_alerts.log | grep "10.0.0.51" | tail
· Finding: Discovered multiple hosts communicating with the same C2 server (198.51.100.77). The IDS explicitly flagged ET INFO Possible HTTP POST Large upload classified as Potential Data Exfiltration.
· Screenshot: ![Data Exfiltration](screenshots/07-exfiltration.png)

---

Phase 2: Splunk SIEM Investigation

NOTE: During query, I discovered that the logs used the term "BLOCK" rather than "DENY" or "DROP".

After manually parsing the logs, I ingested them into Splunk to correlate the events, visualize the timeline, and confirm the attack path.

· Screenshot: ![Splunk overview](screenshots/08-splunk-scan.png)

1. Visualizing the Port Scan

I used SPL (Splunk Processing Language) to aggregate the blocked firewall traffic and identify the top attacking IP.

· Query: index="network_logs"
· Finding: Instantly visualized the port scan originating from 203.0.113.45.
· Screenshot: ![Splunk Port Scan](screenshots/08-splunk-scan.png)

2. Visualizing the Brute Force

I searched for authentication failures to confirm the VPN brute-force attack.

· Query: index=* "failed" src_ip="203.0.113.45" | stats count by user
· Finding: Confirmed the targeted usernames and the volume of failed attempts.
· Screenshot: ![Splunk Brute Force](screenshots/09-splunk-bruteforce.png)

3. Confirming the Breach in Splunk

I searched for the successful authentication event from the attacker's IP.

· Query: index=* "success" OR "accepted" src_ip="203.0.113.45"
· Finding: Confirmed the exact moment the attacker logged in successfully.
· Screenshot: ![Splunk Success](screenshots/10-splunk-success.png)

---

Indicators of Compromise (IOCs)

· Attacker Public IP: 203[.]0[.]113[.]45
· Compromised Accounts: alice, svc_backup
· Attacker Internal VPN IP: 10[.]8[.]0[.]23
· Compromised Internal Hosts: 10[.]0[.]0[.]50, 10[.]0[.]0[.]51, 10[.]0[.]0[.]60
· Command & Control (C2) Server: 198[.]51[.]100[.]77

Conclusion & SOC Verdict

Verdict: True Positive (Successful Breach & Data Exfiltration).

The investigation confirmed a full attack lifecycle. The adversary performed external reconnaissance (port scanning), gained initial access via a VPN brute-force attack (compromising the alice account), established a foothold using the internal IP 10[.]8[.]0[.]23, and utilized lateral movement (SMB/SSH scans) to compromise additional internal hosts. Finally, the attacker established Command & Control (C2) communication and successfully exfiltrated data via large HTTP POST requests.

SOC Recommendations:

· Immediate: Block the attacker IPs (203[.]0[.]113[.]45, 198[.]51[.]100[.]77) at the perimeter firewall.
· Containment: Isolate the compromised internal hosts (10[.]0[.]0[.]50, 10[.]0[.]0[.]51, 10[.]0[.]0[.]60).
· Remediation: Force password resets for alice and svc_backup, and enforce Multi-Factor Authentication (MFA) on the VPN.
· Hardening: Implement an account lockout policy to prevent future brute-force attacks.
