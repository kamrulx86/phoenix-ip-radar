# Deployment — Phoenix IP Radar on VPS host

## Location

- Host: `VPS host` (SSH alias managed on the SOC workspace)
- Working clone: `/opt/phoenix-ip-radar`
- Log file: `/var/log/phoenix-ip-radar/update.log`
- systemd unit files: `/etc/systemd/system/phoenix-ip-radar.service` and `.timer`
- GitHub repo: `https://github.com/kamrulx86/phoenix-ip-radar`
- GitHub CLI account already logged in on VPS: `kamrulx86`

## Install (already performed)

```bash
# 1. Create GitHub repo (if not exists) and clone
gh repo create kamrulx86/phoenix-ip-radar --public --description "Phoenix IP Radar — automated malicious IP intelligence aggregator"
gh repo clone kamrulx86/phoenix-ip-radar /opt/phoenix-ip-radar

# 2. Copy project files into /opt/phoenix-ip-radar (config, scripts, docs, deploy, template)
# 3. Initial commit and push from project files
cd /opt/phoenix-ip-radar
git add -A && git commit -m "feat: initialize Phoenix IP Radar aggregator"
git push origin main

# 4. Install systemd service + timer
cp deploy/phoenix-ip-radar.service /etc/systemd/system/
cp deploy/phoenix-ip-radar.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now phoenix-ip-radar.timer

# 5. First manual run (also tests git push)
systemctl start phoenix-ip-radar.service
journalctl -u phoenix-ip-radar.service -n 80 --no-pager
```

## Schedule

`phoenix-ip-radar.timer`:
- runs daily at **03:00 UTC** and **15:00 UTC**
- `RandomizedDelaySec=7200` adds a random 0–2 hour offset to each trigger
- `Persistent=true` catches up after downtime

Check next run:

```bash
systemctl list-timers --all | grep phoenix
```

## Verify a run

```bash
systemctl status phoenix-ip-radar.service --no-pager
journalctl -u phoenix-ip-radar.service -n 60 --no-pager
tail -n 40 /var/log/phoenix-ip-radar/update.log
cd /opt/phoenix-ip-radar && git status --short && git log -3 --oneline
```

## Manual run now

```bash
systemctl start phoenix-ip-radar.service
```

or direct:

```bash
cd /opt/phoenix-ip-radar
python3 scripts/update.py --push
```

## Troubleshooting git push

```bash
gh auth status
gh auth setup-git
cd /opt/phoenix-ip-radar && git remote -v
```

## Files installed

- `/etc/systemd/system/phoenix-ip-radar.service`
- `/etc/systemd/system/phoenix-ip-radar.timer`
- `/opt/phoenix-ip-radar/` (git working tree; updater lives in `scripts/update.py`)
- `/var/log/phoenix-ip-radar/update.log` (created on first run)
