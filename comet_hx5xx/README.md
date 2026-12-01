# Comet Hx5xx SNMP sensors

## What it monitors

Temperature/humidity/pressure transmitters of the COMET SYSTEM Hx5xx series
with Ethernet/SNMP (H3531, H3531R, H3530, H4531, H7531, H7530, H0530), detected
via sysObjectID `.1.3.6.1.4.1.22626.1.2`.

Services:

- `Temperature` — temperature channel, uses Checkmk's built-in temperature
  rule. Without a rule, the alarm limits configured on the device are used.
- `Temperature dew point` — if the device computes the dew point.
- `Humidity` — relative humidity, uses the built-in humidity rule (device
  alarm limits as fallback).
- `Computed value` — other computed values (e.g. absolute humidity), if
  configured on the device.
- `Pressure` — atmospheric pressure (H7530/H7531 only), with graph.
- `Binary input <n>` — state of the binary inputs and their alarms.
- `Relay <n>` — relay states (only if enabled in the discovery rule).
- `Alarms` — device alarms (alarm 1/2 per channel, binary input alarms) with
  device type, name and serial number.

A channel reporting a sensor error ("Error N") is UNKNOWN.

## Requirements

- Checkmk 2.3.0p1 or newer.
- Device monitored via SNMP (v1/v2c).

## Installation

```bash
mkp add comet_hx5xx-1.0.0.mkp
mkp enable comet_hx5xx 1.0.0
```

Then re-run the service discovery of your Comet hosts.

## Configuration

- **Temperature** and **Humidity** (built-in rules) — levels for the
  temperature, dew point and humidity services.
- **Setup > Services > Service monitoring rules**:
  - **Comet Hx5xx computed value** — levels for computed values.
  - **Comet Hx5xx atmospheric pressure** — levels for the pressure.
  - **Comet Hx5xx binary inputs** — expected input state and alarm state.
  - **Comet Hx5xx relays** — expected relay state.
  - **Comet Hx5xx device alarms** — states for active device alarms.
- **Setup > Services > Discovery rules > Comet Hx5xx discovery** — which
  binary inputs get a service, and whether relays are discovered.

## Changelog

- **1.0.0** — Initial release. Verified against an SNMP walk of an H3531.
