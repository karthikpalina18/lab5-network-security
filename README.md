# Lab 5 | Anomaly detection and log management

The lab runs on one Linux VM using Docker Compose. syslog-ng accepts newline-delimited JSON security records and forwards them over TCP to a Python log-based IDS. The IDS indexes every event in Elasticsearch, correlates suspicious events, and indexes alerts separately for Kibana. It sends one SMTP email per alert to Mailpit, where the administrator can inspect the message.

```mermaid
flowchart LR
    A[Synthetic device logs] -->|TCP 5514| B[syslog-ng]
    B -->|TCP 5515| C[Python IDS]
    C -->|Events and alerts| D[Elasticsearch]
    D --> E[Kibana Discover and Lens]
    C -->|SMTP 1025| F[Mailpit inbox]
```

## Install and start

1. On a Linux VM, install Docker Engine with the Compose plugin. Use the official installation guide for your distro. Allow the VM enough memory for Elasticsearch, Kibana and the host OS. [Docker Engine installation](https://docs.docker.com/engine/install/)
2. Copy this directory to the VM, open a terminal in it and run the following commands. The collector image installs syslog-ng from Debian. Compose pulls Elasticsearch, Kibana, Python and Mailpit, and mounts the IDS source into its container.

   ```sh
   docker compose config --quiet
   docker compose up -d --build
   docker compose ps
   docker compose logs -f ids
   ```

3. Wait for `IDS listening on TCP 5515`, then press Ctrl+C to exit the log viewer. Open Kibana at `http://127.0.0.1:5601` and Mailpit at `http://127.0.0.1:8025` inside the VM. From the host, use an SSH tunnel if needed.

   ```sh
   ssh -L 5601:127.0.0.1:5601 -L 8025:127.0.0.1:8025 user@vm
   ```

   The published ports bind to loopback. Elasticsearch security is disabled for the isolated lab.

## Run the five scenarios

Use Python 3 on the VM. The replay sends fabricated audit records to the collector on localhost. Keep the printed `run_id` for verification.

```sh
python3 lab.py test
python3 lab.py replay
docker compose logs --tail=25 ids
```

| Rule | Scenario and trigger | Priority log and rationale | Administrator review |
| --- | --- | --- | --- |
| SSH-01 | An authentication abuse pattern reaches five SSH failures for a source and destination inside 60 seconds. A sixth failure in the same burst does not create another alert. | High. SSH authentication records identify the attempted account, source and host. | Check for later successful logins and verify the account owner. |
| NET-01 | A source contacts six distinct ports denied by the same destination's firewall inside 60 seconds. | Medium. Denied firewall events show which ports were probed and which host was targeted. | Compare the source with inventory and scheduled scans. |
| WEB-01 | A source generates access denials for five distinct restricted paths on the same destination inside 60 seconds. | Medium. Reverse-proxy denials reveal which paths were requested and which application was targeted. | Review neighboring access records and check whether any related request succeeded. |
| IAM-01 | The identity audit source records a privileged account addition marked unapproved. | High. The account name ties the privilege change to an identity for review. | Check the identity audit trail and the approval record. |
| FIM-01 | File-integrity telemetry reports an unapproved change to a protected file. The example uses /etc/sudoers. | High. The path identifies a security-sensitive access policy. | Verify the change against authorized maintenance and compare with trusted configuration. |

The control records use `192.0.2.99`. They cover one SSH failure, approved identity and file changes, repeat denials to one port and repeat denials on one path. The expected result is 33 raw records and five alerts, with no control alerts. The three burst rules evaluate collector arrival time and isolate each run, source and destination. Single-event rules use the audit sensor's explicit approval field. The replay uses documentation IP ranges.

## Visualize and verify

1. In Kibana, open **Stack Management → Data Views**. Create views for `lab5-events` and `lab5-alerts`, with `@timestamp` as the time field. Set the time picker to **Last 15 minutes** after replaying. [Kibana data views](https://www.elastic.co/docs/explore-analyze/find-and-organize/data-views)
2. In Discover, choose the event view and filter with `run_id : "REPLACE_WITH_RUN_ID"`. Expect 33 hits. Add columns for `kind`, `sensor`, `source_ip` and `destination_ip`.
3. Switch to the alert view with the same filter. Expect five hits, one per rule. Add `rule_id`, `severity`, `source_ip` and `evidence_count`. Expand an alert and use an ID from `evidence_ids` to locate its raw event with `event_id : "PASTE_ID"` in the event view. Verify that `source_ip : "192.0.2.99"` yields no hits in the alert view for that run.
4. In **Stack Management → Saved Objects**, import [kibana-saved-objects.ndjson](kibana-saved-objects.ndjson). Open **Lab 5 Security Overview** and replace the dashboard filter with the current replay ID. The Vega panels show one alert per rule, and three high versus two medium alerts.
5. Open Mailpit and search for the replay's run ID in the message bodies. Verify five messages. Subjects identify the rule and priority. Bodies give the UTC time, endpoints, run ID and evidence IDs.
6. For submission evidence, capture Discover with the five alert rows and visible run filter, the dashboard with both panels, and the Mailpit inbox for that run. The raw log view and expanded alert show how alert evidence connects back to the source events.

## Results and limitations

The live replay `6b83d4780778491b82c835c2abf3adb9` produced 33 indexed events, five alerts, zero control alerts and five messages in the local Mailpit inbox. Every evidence ID resolved to an indexed raw event. See [live verification](evidence/live-verification.txt) and the [raw events](evidence/raw-events.png), [alerts](evidence/alerts.png), [dashboard](evidence/dashboard.png) and [inbox](evidence/mailpit.png) screenshots. The [detector test](detector-test.txt) separately verifies the window expiration boundary.

These detections flag patterns for triage. An authorized scanner may trigger NET-01, and users sharing an IP address may collectively trigger a burst rule. Approvals are accepted from normalized input records. The prototype assumes trusted local telemetry, keeps correlation state in memory and logs index or email delivery failures. A production version should authenticate and normalize sensor feeds, deduplicate events, persist correlation state and delivery retries, and tune thresholds against observed baselines. A follow-up comparison could measure the same cases against Wazuh rules and file-integrity alerts.

Run `docker compose down` to stop the lab. The named Elasticsearch volume retains indexed events and alerts.

## Repository contents

- `compose.yaml` defines the five services.
- `collector/` contains the syslog-ng image and forwarding configuration.
- `lab.py` implements the IDS, SMTP alerts, fixture replay and detector verification.
- `detector-test.txt` records the local verification output.

The collector uses syslog-ng's TCP network driver with a custom forwarding template. [syslog-ng network destination](https://syslog-ng.github.io/admin-guide/070_Destinations/150_Network/README.html)

