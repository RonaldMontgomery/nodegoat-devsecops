# Runtime monitoring (Falco on the EC2 host)

Threat T7 (container to host) and requirement SR-10 (at least one working runtime
detection). Terraform: [infra/monitoring.tf](../infra/monitoring.tf).

| Piece | What it does |
|---|---|
| Falco, modern eBPF driver | Watches syscalls on the host and in every container. Installed from Falco's apt repository, trusting only the pinned signing key `478B2FBB…B35B1B1F` ([scripts/host-falco.sh](../scripts/host-falco.sh)). |
| Rules | Falco's default ruleset (including **Terminal shell in container**) plus [monitoring/falco/nodegoat_rules.yaml](../monitoring/falco/nodegoat_rules.yaml): **Unexpected process in NodeGoat app container**. The app image contains only `node`, so any other process there means command execution. |
| `nodegoat-falco-setup` SSM document + association | Installs and configures Falco on creation and re-checks every 30 minutes (idempotent). |
| CloudWatch agent | Installed from AWS's SSM Distributor package; ships `/var/log/falco/events.json` to the `/nodegoat/falco` log group (30-day retention, encrypted with a customer-managed KMS key that CloudWatch Logs may use only for that group). The host role can write only to that group. |
| Deploy precondition | `scripts/deploy-host.sh` refuses to deploy while Falco is not running. |

## Detection test (CloudShell)

Runs a **disposable** container from the MongoDB image already on the host (pinned
digest, so nothing new is downloaded), opens a shell with a terminal, and then reads
the alert from the host file and from CloudWatch.

```bash
export AWS_PAGER="" R=us-east-1 I=i-074746718c7e73330
MONGO='mongo:8.0@sha256:479e85ced54ffb8a40dade1dcde2da2a9ae858515b9415e9cc54bfb8f0575d01'

# 1. Shell in a throwaway container (Falco rule: Terminal shell in container)
c=$(aws ssm send-command --region $R --instance-ids $I --document-name AWS-RunShellScript \
  --comment "Falco detection test" \
  --parameters "commands=[\"docker run --rm -t --name falco-test --entrypoint /bin/sh $MONGO -c 'id; sleep 1'\",\"sleep 5\",\"tail -n 3 /var/log/falco/events.json\"]" \
  --query Command.CommandId --output text); sleep 25
aws ssm get-command-invocation --region $R --command-id $c --instance-id $I \
  --query StandardOutputContent --output text

# 2. The same alert in CloudWatch Logs
aws logs filter-log-events --region $R --log-group-name /nodegoat/falco \
  --filter-pattern '"Terminal shell in container"' --max-items 1 \
  --query 'events[0].message' --output text | jq '{time, rule, priority,
    process: .output_fields["proc.cmdline"], container_id: .output_fields["container.id"],
    container_name: .output_fields["container.name"], image: .output_fields["container.image.repository"]}'
```

Record for the report: `time`, `rule`, `process`, `container_id` (midterm plan:
"retain the timestamp, rule, process and container ID").
