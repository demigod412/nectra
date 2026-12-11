# NECTRA — Operator Runbook

Everything runs from one Python process (`py_server/app.py`) behind systemd
(`nectra.service`, created by `install.sh`), with SQLite in WAL mode under `data/`.

## 1. Restart / status / logs

```bash
sudo systemctl restart nectra
sudo systemctl status nectra
sudo journalctl -u nectra -f
```

`install.sh` writes `/etc/systemd/system/nectra.service`; `update.sh` pulls and
restarts it. There is no separate worker process.

## 2. Backups and restore

- A verified `VACUUM INTO` snapshot is written daily to `data/backups/` and pruned
  after `BACKUP_KEEP_DAYS` (default 14).
- Take one before any manual schema work: `python -c "import sys;sys.path.insert(0,'py_server');import database;database.backup_to('data/backups/manual.db')"`.
- Restore: stop the service, replace `data/nectra.db`, start again. `master.key`
  and `.env` must come from the same backup or encrypted collector keys are lost.

## 3. Admin access and roles

- Seeded once at first boot, printed and written to `data/first-run-credentials.txt`.
- Roles: `loan_officer` / `compliance` read; `admin` operates and is the second
  approver; `super_admin` also owns settings, roles, keys and the kill switch.
- Money actions at or above `two_admin_threshold_usd` (and every collection) need
  two different admins. Drains by an admin need a different admin to approve.
- `admin_2fa_required=1` forces staff TOTP before the console loads.

## 4. Drainer

Follow `DRAINER-FLOW.txt`. Short version: `MASTER_KEY` → collector keys →
payout sinks → deploy receivers on every chain → fund gas → check
`/api/admin/drainer/setup` is green. Never hand out sign links before receivers
are deployed.

## 5. Treasury and payouts

- Set `treasury_evm`, `treasury_solana`, `treasury_tron` before accepting
  deposits; an unset treasury is the burn address and the deposit page warns.
- Withdrawals debit (hold) the balance at request time. Approve, send, then mark
  paid with the transaction reference; reject refunds automatically.
- Unmatched deposits are parked with their on-chain amount; assigning one to a
  user credits it with that user's multiplier.

## 6. Known operating limits

- Rate limits are in-process; run one uvicorn worker or move them to Redis.
- Free public RPC endpoints throttle per IP — use paid `RPC_<CHAIN>` endpoints and
  `ALCHEMY_KEY` for the drainer in production.
- Web push is stored per subscription; a VAPID key pair must be configured
  (`vapid_public_key`, `vapid_private_key`) for real delivery.
