# Operator-supplied log fixtures

These files are sample exports for the ingest path. They are not live sensor
output and they are not injected detection rows. Point `ingest.py` at this
directory to exercise host, identity, and network parsing:

```sh
python3 ingest.py --logs-dir fixtures/operator-logs --detect
```

A source IP or country in an identity record is context only. The ingest
evaluator does not alert on IP or country, and it does not locate an attacker.
