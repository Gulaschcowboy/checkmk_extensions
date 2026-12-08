# FS.COM switches (FSOS) hardware via SNMP

## What it monitors

Hardware health of FS.COM switches running FSOS, read from the FS health
subtree `.1.3.6.1.4.1.52642.1.1.1.888`. The standard MIBs for these values
(HOST-RESOURCES, ENTITY-SENSOR) are empty on these switches, so Checkmk's
built-in checks find nothing but interfaces.

Detection: sysObjectID below `.1.3.6.1.4.1.52642.` and the FS health subtree
present.

Services:

- `CPU utilization` — CPU load in percent (built-in rule "CPU utilization for
  simple devices", default 80/90 %).
- `Memory` — used/total memory (built-in rule "Main memory usage of simple
  devices", default 80/90 % used).
- `Temperature <sensor>` — one service per temperature sensor, e.g. `T1`
  (built-in "Temperature" rule; the device reports no thresholds, default
  60/70 °C).
- `Fan <n>` — fan speed in RPM (built-in rule "FAN speed of hardware devices",
  default WARN below 1000 RPM, CRIT below 500 RPM).
- `Voltage <n>` — one service per voltage rail. The device does not name the
  rails, so they are numbered in reported order. There are no default levels
  (no nominal values known); set them per rail with the built-in "Voltage
  Sensor" rule, e.g. with the service condition `Voltage 5$`.
- `Hardware status` — fan and voltage status as reported by the switch
  (`Normal` = OK, anything else = CRIT).

On a stack the device reports one set of values (the stack master).

HW/SW inventory:

- `software.os` — vendor `FS.COM`, name `FSOS` and the FSOS version (e.g.
  `3.6.7.55090`). FSOS puts its version only into entPhysicalFirmwareRev of
  the chassis entity (ENTITY-MIB), not into sysDescr, so the built-in "SNMP
  Info" service does not show it. In a stack with differing member versions
  all versions are listed. Firmware changes show up in the inventory history;
  the built-in "HW/SW Inventory" check can alert on software changes.

  Note: the built-in ENTITY-MIB inventory shows a different value
  (entPhysicalSoftwareRev) in the `software` column of
  `hardware.components.chassis`. That is not the FSOS version.

## Requirements

- Checkmk 2.3.0p1 or newer.
- Switch monitored via SNMP (v2c/v3).

Note: on the tested FSOS version the bridge forwarding table
(`.1.3.6.1.2.1.17.4.3`) loops when walked. Checkmk does not query it, but a
full `cmk --snmpwalk` of such a switch never finishes. Walk subtrees instead.

## Installation

```bash
mkp add fs_switch-1.0.0.mkp
mkp enable fs_switch 1.0.0
```

Then re-run the service discovery of your FS switches.

## Changelog

- **1.0.0** — Initial release. Verified against an S3400C-24MG4S-P with
  FSOS 3.6.7 on Checkmk 3.0.
