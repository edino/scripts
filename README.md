# scripts

Health check scripts for Sophos Firewall appliances. They run diagnostic commands (system, disks, network, services) on the appliance and write
the answers to one log file, `/var/tam_healthcheck_<serial>-<time>.log`.

| Script | What it does |
|---|---|
| `healthcheck_script.py` | runs the checks |
| `healthcheck_script_v1_diskspace_check2.py` | another version, with a menu of four choices |

The log holds details of the firewall and its network: look through it before you share it. Not an official Sophos tool.
