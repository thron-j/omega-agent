# Omega Agent

An autonomous defensive endpoint agent — maintains its own behavioral baseline, talks to peers in a mesh, pulls signed model updates, and reports health back to a coordinator.

**Community:** [Join the JE Horizon Discord][je-horizon-discord] for questions, benchmarks, and early access.

## Why this exists

Most endpoint agents are dumb collectors. Omega is an experiment in giving the endpoint enough autonomy to:

- Hold its own behavioral baseline and flag drift locally
- Coordinate with peer agents on the same network (no centralized SPOF)
- Pull updated detection models from a coordinator on its own schedule
- Run encrypted comms back to the SOC, signed and replay-protected

## Modules

| File | Purpose |
|---|---|
| `omega_agent.py` | Main agent loop |
| `baseline_manager.py` | Per-host behavioral baseline (process tree, network fingerprint, file activity) |
| `comms_client.py` | Encrypted bidirectional comms back to coordinator |
| `crypto_utils.py` | Signing, AEAD, key rotation primitives |
| `peer_network.py` | Peer-to-peer agent mesh |
| `model_update_loop.py` | Pulls + verifies updated detection models |
| `health_monitor.py` | Self-health, watchdog, restart logic |
| `memory_scan.py` | In-process memory inspection |
| `recon_module.py` | Local-host inventory |
| `system_tools.py` | OS abstraction layer |
| `license_checker.py` | Licensing/feature gating |

## Architecture

```
   Endpoint                 Coordinator
   ────────                 ───────────
   omega_agent ◄──► comms_client ◄──► SOC
       │
       ├── baseline_manager
       ├── memory_scan
       ├── recon_module
       ├── model_update_loop ◄── pulls signed detection models
       └── peer_network ◄──► other Omega agents (mesh)
```

## Status

Working prototype. Baseline + comms + peer mesh are functional; the model update loop is wired to a stub coordinator.

## Getting started

```bash
git clone https://github.com/thron-j/omega-agent.git
cd omega-agent
pip install -r requirements.txt
# Configure your coordinator endpoint in config.yml (template provided in source)
python omega_agent.py
```

## Pairing

Omega is designed to pair with [haven-blue-suite](../haven-blue-suite) as the coordinator/SIEM, but the comms protocol is documented and you can wire it to any backend.

## License

Educational and research use. Production deployment requires contact.

## Attribution

Credit for the original documentation.

> Thomas D. Jarvis, JE Horizon LLC (https://jehorizon.com)

Questions or feedback? [Join the JE Horizon Discord][je-horizon-discord].

[je-horizon-discord]: https://discord.gg/PtuHZDv5ju
