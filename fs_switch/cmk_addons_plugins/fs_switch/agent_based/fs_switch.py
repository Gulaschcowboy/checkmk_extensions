#!/usr/bin/env python3
# Copyright (C) 2026 Alex Wilms - License: GNU General Public License v2
"""FS.COM (FSOS) switches: CPU, memory, temperature, fans, voltages.

Detected via sysObjectID .1.3.6.1.4.1.52642.* plus the presence of the
FS health subtree .1.3.6.1.4.1.52642.1.1.1.888. The standard MIBs for
these values (HOST-RESOURCES, ENTITY-SENSOR) are empty on FSOS.

Subtree .888 (scalars, verified on S3400C-24MG4S-P, FSOS 3.6.7):
  .1.1.0  memory total (KiB)       .1.2.0  memory used (KiB)
  .1.3.0  memory free (KiB)        .1.4.0  memory usage (%)
  .2.2.0  CPU utilization (%)
  .2.3.0  temperatures as text     "T1 38.0C, T2 36.25C, T3 36.25C "
  .3.1.0  fan speeds as text       "FAN1 4778RPM, FAN2 8530RPM FAN3 4860RPM "
  .3.2.0  fan status               "Normal"
  .4.1.0  voltages as text         "3.1668V, 0.96397V, 0.8960V, 1.5145V, 12.2148V "
  .4.2.0  voltage status           "Normal"
The text values are parsed with regexes because the separators are not
consistent (see the fan string).
"""

import re
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from cmk.agent_based.v1 import check_levels as check_levels_v1
from cmk.agent_based.v2 import (
    all_of,
    CheckPlugin,
    CheckResult,
    DiscoveryResult,
    exists,
    get_value_store,
    Result,
    Service,
    SimpleSNMPSection,
    SNMPTree,
    startswith,
    State,
    StringTable,
)
from cmk.plugins.lib.cpu_util import check_cpu_util
from cmk.plugins.lib.fan import check_fan
from cmk.plugins.lib.memory import check_element
from cmk.plugins.lib.temperature import check_temperature

STATUS_OK = "normal"

_RE_TEMP = re.compile(r"([A-Za-z]+\d+)\s+(-?\d+(?:\.\d+)?)\s*C\b")
_RE_FAN = re.compile(r"([A-Za-z]+)(\d+)\s+(\d+)\s*RPM", re.IGNORECASE)
_RE_VOLT = re.compile(r"(-?\d+(?:\.\d+)?)\s*V\b")


@dataclass(frozen=True)
class Section:
    mem_total: int | None = None
    mem_used: int | None = None
    cpu_util: float | None = None
    temperatures: Mapping[str, float] = field(default_factory=dict)
    fans: Mapping[str, int] = field(default_factory=dict)
    fan_status: str = ""
    voltages: Mapping[str, float] = field(default_factory=dict)
    voltage_status: str = ""


def _to_int(text: str) -> int | None:
    try:
        return int(text.strip())
    except (ValueError, AttributeError):
        return None


def parse_fs_switch(string_table: StringTable) -> Section | None:
    if not string_table or not string_table[0]:
        return None
    row = string_table[0]
    (mem_total, mem_used, mem_free, _mem_perc, cpu, temps, fans, fan_status, volts,
     volt_status) = row

    total = _to_int(mem_total)
    used = _to_int(mem_used)
    free = _to_int(mem_free)
    if used is None and total is not None and free is not None:
        used = total - free
    cpu_util = _to_int(cpu)

    return Section(
        mem_total=total,
        mem_used=used,
        cpu_util=None if cpu_util is None else float(cpu_util),
        temperatures={name: float(val) for name, val in _RE_TEMP.findall(temps)},
        fans={idx: int(rpm) for _prefix, idx, rpm in _RE_FAN.findall(fans)},
        fan_status=fan_status.strip(),
        voltages={str(i): float(v) for i, v in enumerate(_RE_VOLT.findall(volts), start=1)},
        voltage_status=volt_status.strip(),
    )


snmp_section_fs_switch = SimpleSNMPSection(
    name="fs_switch",
    detect=all_of(
        startswith(".1.3.6.1.2.1.1.2.0", ".1.3.6.1.4.1.52642."),
        exists(".1.3.6.1.4.1.52642.1.1.1.888.2.2.0"),
    ),
    fetch=SNMPTree(
        base=".1.3.6.1.4.1.52642.1.1.1.888",
        oids=[
            "1.1.0",  # memory total
            "1.2.0",  # memory used
            "1.3.0",  # memory free
            "1.4.0",  # memory usage %
            "2.2.0",  # CPU utilization %
            "2.3.0",  # temperatures (text)
            "3.1.0",  # fan speeds (text)
            "3.2.0",  # fan status
            "4.1.0",  # voltages (text)
            "4.2.0",  # voltage status
        ],
    ),
    parse_function=parse_fs_switch,
)


def _status_result(label: str, status: str) -> Result:
    state = State.OK if status.lower() == STATUS_OK else State.CRIT
    return Result(state=state, summary=f"{label}: {status}")


def _two_levels(value: Any) -> tuple[float, float] | None:
    """Accept legacy (warn, crit) and form-spec ("fixed", (warn, crit)) levels."""
    if isinstance(value, tuple) and len(value) == 2:
        if value[0] == "fixed" and isinstance(value[1], tuple):
            return value[1]
        if value[0] == "no_levels":
            return None
        if all(isinstance(v, (int, float)) for v in value):
            return (float(value[0]), float(value[1]))
    return None


# CPU utilization


def discover_fs_switch_cpu(section: Section) -> DiscoveryResult:
    if section.cpu_util is not None:
        yield Service()


def check_fs_switch_cpu(params: Mapping[str, Any], section: Section) -> CheckResult:
    if section.cpu_util is None:
        return
    yield from check_cpu_util(
        util=section.cpu_util,
        params=params,
        value_store=get_value_store(),
        this_time=time.time(),
    )


check_plugin_fs_switch_cpu = CheckPlugin(
    name="fs_switch_cpu",
    sections=["fs_switch"],
    service_name="CPU utilization",
    discovery_function=discover_fs_switch_cpu,
    check_function=check_fs_switch_cpu,
    check_ruleset_name="cpu_utilization_os",
    check_default_parameters={"util": (80.0, 90.0)},
)


# Memory


def discover_fs_switch_mem(section: Section) -> DiscoveryResult:
    if section.mem_total and section.mem_used is not None:
        yield Service()


def check_fs_switch_mem(params: Mapping[str, Any], section: Section) -> CheckResult:
    if not section.mem_total or section.mem_used is None:
        return
    levels = params.get("levels")
    if isinstance(levels, tuple) and len(levels) == 2 and not isinstance(levels[0], str):
        levels = ("perc_used", levels)
    yield from check_element(
        "Usage",
        section.mem_used * 1024,
        section.mem_total * 1024,
        levels,
        metric_name="mem_used",
    )


check_plugin_fs_switch_mem = CheckPlugin(
    name="fs_switch_mem",
    sections=["fs_switch"],
    service_name="Memory",
    discovery_function=discover_fs_switch_mem,
    check_function=check_fs_switch_mem,
    check_ruleset_name="memory_simple_single",
    check_default_parameters={"levels": ("perc_used", (80.0, 90.0))},
)


# Temperature


def discover_fs_switch_temp(section: Section) -> DiscoveryResult:
    for name in section.temperatures:
        yield Service(item=name)


def check_fs_switch_temp(item: str, params: Mapping[str, Any], section: Section) -> CheckResult:
    if (reading := section.temperatures.get(item)) is None:
        return
    yield from check_temperature(
        reading,
        params,
        unique_name=f"fs_switch_temp_{item}",
        value_store=get_value_store(),
    )


check_plugin_fs_switch_temp = CheckPlugin(
    name="fs_switch_temp",
    sections=["fs_switch"],
    service_name="Temperature %s",
    discovery_function=discover_fs_switch_temp,
    check_function=check_fs_switch_temp,
    check_ruleset_name="temperature",
    check_default_parameters={"levels": (60.0, 70.0)},
)


# Fans


def discover_fs_switch_fan(section: Section) -> DiscoveryResult:
    for idx in section.fans:
        yield Service(item=idx)


def check_fs_switch_fan(item: str, params: Mapping[str, Any], section: Section) -> CheckResult:
    if (rpm := section.fans.get(item)) is None:
        return
    fan_params = dict(params)
    for key in ("lower", "upper"):
        if key in fan_params:
            fan_params[key] = _two_levels(fan_params[key])
    yield from check_fan(rpm, fan_params)


check_plugin_fs_switch_fan = CheckPlugin(
    name="fs_switch_fan",
    sections=["fs_switch"],
    service_name="Fan %s",
    discovery_function=discover_fs_switch_fan,
    check_function=check_fs_switch_fan,
    check_ruleset_name="hw_fans",
    check_default_parameters={"lower": (1000, 500), "output_metrics": True},
)


# Voltages


def discover_fs_switch_voltage(section: Section) -> DiscoveryResult:
    for idx in section.voltages:
        yield Service(item=idx)


def check_fs_switch_voltage(
    item: str, params: Mapping[str, Any], section: Section
) -> CheckResult:
    # The rails are unnamed and the device reports no thresholds, so there are
    # no default levels. Levels come from the built-in "Voltage Sensor" rule;
    # the device's own voltage status is shown in "Hardware status".
    if (value := section.voltages.get(item)) is None:
        return
    yield from check_levels_v1(
        value,
        levels_upper=_two_levels(params.get("levels")),
        levels_lower=_two_levels(params.get("levels_lower")),
        metric_name="voltage",
        render_func=lambda v: f"{v:.3f} V",
        label="Voltage",
    )


check_plugin_fs_switch_voltage = CheckPlugin(
    name="fs_switch_voltage",
    sections=["fs_switch"],
    service_name="Voltage %s",
    discovery_function=discover_fs_switch_voltage,
    check_function=check_fs_switch_voltage,
    check_ruleset_name="voltage",
    check_default_parameters={},
)


# Hardware status (device-reported fan and voltage status)


def discover_fs_switch_hw_status(section: Section) -> DiscoveryResult:
    if section.fan_status or section.voltage_status:
        yield Service()


def check_fs_switch_hw_status(section: Section) -> CheckResult:
    if not section.fan_status and not section.voltage_status:
        yield Result(state=State.UNKNOWN, summary="Device reports no fan or voltage status")
        return
    if section.fan_status:
        yield _status_result("Fans", section.fan_status)
    if section.voltage_status:
        yield _status_result("Voltages", section.voltage_status)


check_plugin_fs_switch_hw_status = CheckPlugin(
    name="fs_switch_hw_status",
    sections=["fs_switch"],
    service_name="Hardware status",
    discovery_function=discover_fs_switch_hw_status,
    check_function=check_fs_switch_hw_status,
)
