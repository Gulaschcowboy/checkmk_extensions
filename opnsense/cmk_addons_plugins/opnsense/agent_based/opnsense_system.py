#!/usr/bin/env python3
"""OPNsense system check — subsystem status, uptime, load, memory, swap."""
import json
import re
from cmk.agent_based.v2 import (
    AgentSection,
    CheckPlugin,
    Metric,
    Result,
    Service,
    State,
    check_levels,
    render,
)


def parse_opnsense_system(string_table):
    if not string_table:
        return {}
    try:
        return json.loads(string_table[0][0])
    except (ValueError, IndexError):
        return {}


agent_section_opnsense_system = AgentSection(
    name="opnsense_system",
    parse_function=parse_opnsense_system,
)


def _uptime_seconds(uptime_str):
    # e.g. "3 days, 04:52:30"
    if not uptime_str:
        return None
    days = 0
    m = re.search(r"(\d+)\s+day", uptime_str)
    if m:
        days = int(m.group(1))
    hms = re.search(r"(\d{1,2}):(\d{2}):(\d{2})", uptime_str)
    secs = days * 86400
    if hms:
        secs += int(hms.group(1)) * 3600 + int(hms.group(2)) * 60 + int(hms.group(3))
    return secs


# --------------------------------------------------------------------------
# System status + uptime + load
# --------------------------------------------------------------------------
def discover_opnsense_system(section):
    if section:
        yield Service()


def check_opnsense_system(section):
    if not section:
        return

    status = section.get("status", {})
    if isinstance(status, dict) and "_error" not in status:
        meta = status.get("metadata", {})
        subsystems = meta.get("subsystems", [])
        # collect subsystem messages with severity
        problems = []
        for sub in subsystems:
            if isinstance(sub, dict):
                sev = sub.get("status", 0)
                msg = sub.get("message", "")
                title = sub.get("title", "")
                if sev and sev > 2:
                    problems.append((sev, title, msg))
        if problems:
            worst = max(p[0] for p in problems)
            state = State.CRIT if worst >= 3 else State.WARN
            txt = "; ".join("%s: %s" % (t or "subsystem", m) for _, t, m in problems)
            yield Result(state=state, summary="Subsystem notifications: %s" % txt)
        else:
            yield Result(state=State.OK, summary="No pending subsystem notifications")

    time_info = section.get("time", {})
    if isinstance(time_info, dict) and "_error" not in time_info:
        up = _uptime_seconds(time_info.get("uptime", ""))
        if up is not None:
            yield Result(state=State.OK, summary="Uptime: %s" % render.timespan(up))
            yield Metric("uptime", up)
        loadavg = time_info.get("loadavg", "")
        m = re.findall(r"[\d.]+", loadavg)
        if len(m) >= 3:
            l1, l5, l15 = float(m[0]), float(m[1]), float(m[2])
            yield Result(state=State.OK,
                         summary="Load: %.2f/%.2f/%.2f" % (l1, l5, l15))
            yield Metric("load1", l1)
            yield Metric("load5", l5)
            yield Metric("load15", l15)


check_plugin_opnsense_system = CheckPlugin(
    name="opnsense_system",
    service_name="OPNsense System",
    discovery_function=discover_opnsense_system,
    check_function=check_opnsense_system,
)


# --------------------------------------------------------------------------
# Memory (+ swap)
# --------------------------------------------------------------------------
def discover_opnsense_memory(section):
    res = section.get("resources", {}) if section else {}
    if isinstance(res, dict) and res.get("memory"):
        yield Service()


def check_opnsense_memory(params, section):
    res = section.get("resources", {})
    if not isinstance(res, dict) or "_error" in res:
        yield Result(state=State.UNKNOWN, summary="No memory data")
        return
    mem = res.get("memory", {})
    try:
        total = int(mem.get("total", 0))
        used = int(mem.get("used", 0))
    except (ValueError, TypeError):
        yield Result(state=State.UNKNOWN, summary="Unparsable memory data")
        return
    if total <= 0:
        yield Result(state=State.UNKNOWN, summary="No memory total reported")
        return

    pct = 100.0 * used / total
    levels_upper = params.get("levels", ("fixed", (80.0, 90.0)))

    result, metric = check_levels(
        pct,
        levels_upper=levels_upper,
        metric_name="mem_used_percent",
        render_func=lambda v: "%.1f%%" % v,
        boundaries=(0, 100),
    )
    yield Result(state=result.state,
                 summary="Used: %s of %s (%s)"
                 % (render.bytes(used), render.bytes(total), result.summary))
    yield metric

    if levels_upper[0] == "fixed":
        warn, crit = levels_upper[1]
        yield Metric("mem_used", used, levels=(total * warn / 100, total * crit / 100),
                     boundaries=(0, total))
    else:
        yield Metric("mem_used", used, boundaries=(0, total))

    # swap
    swap = section.get("swap", {})
    if isinstance(swap, dict) and "_error" not in swap:
        devs = swap.get("swap", [])
        s_total = s_used = 0
        for d in devs:
            try:
                s_total += int(d.get("total", 0)) * 1024
                s_used += int(d.get("used", 0)) * 1024
            except (ValueError, TypeError):
                pass
        if s_total > 0:
            s_pct = 100.0 * s_used / s_total
            swap_levels = params.get("swap_levels", ("no_levels", None))
            s_result = next(
                r for r in check_levels(
                    s_pct,
                    levels_upper=swap_levels,
                    render_func=lambda v: "%.1f%%" % v,
                )
                if isinstance(r, Result)
            )
            yield Result(state=s_result.state,
                         summary="Swap: %s of %s (%s)"
                         % (render.bytes(s_used), render.bytes(s_total),
                            s_result.summary))
            if swap_levels[0] == "fixed":
                s_warn, s_crit = swap_levels[1]
                yield Metric("swap_used", s_used,
                             levels=(s_total * s_warn / 100, s_total * s_crit / 100),
                             boundaries=(0, s_total))
            else:
                yield Metric("swap_used", s_used, boundaries=(0, s_total))


check_plugin_opnsense_memory = CheckPlugin(
    name="opnsense_memory",
    sections=["opnsense_system"],
    service_name="OPNsense Memory",
    discovery_function=discover_opnsense_memory,
    check_function=check_opnsense_memory,
    check_default_parameters={
        "levels": ("fixed", (80.0, 90.0)),
        "swap_levels": ("fixed", (25.0, 50.0)),
    },
    check_ruleset_name="opnsense_memory",
)


# --- Temperature sensors (diagnostics/system/system_temperature) -----------
# e.g. [{"device": "dev.cpu.0.temperature", "device_seq": "0",
#        "temperature": "45.0", "type": "cpu", "type_translated": "CPU"}]

def _temperature_sensors(section):
    sensors = {}
    data = section.get("temperature") if isinstance(section, dict) else None
    if isinstance(data, dict):
        data = data.get("rows") or data.get("items") or []
    if not isinstance(data, list):
        return sensors
    for entry in data:
        if not isinstance(entry, dict):
            continue
        m = re.search(r"-?\d+(?:\.\d+)?", str(entry.get("temperature", "")))
        if not m:
            continue
        kind = entry.get("type_translated") or entry.get("type") or "Sensor"
        name = "%s %s" % (kind, entry.get("device_seq", entry.get("device", "")))
        sensors[name.strip()] = (float(m.group(0)), entry.get("device", ""))
    return sensors


def discover_opnsense_temperature(section):
    for item in sorted(_temperature_sensors(section)):
        yield Service(item=item)


def check_opnsense_temperature(item, params, section):
    sensor = _temperature_sensors(section).get(item)
    if sensor is None:
        err = (section.get("temperature") or {}) if isinstance(section, dict) else {}
        if isinstance(err, dict) and err.get("_error"):
            yield Result(state=State.UNKNOWN, summary="API error: %s" % err["_error"])
        else:
            yield Result(state=State.UNKNOWN, summary="Sensor not found in API data")
        return
    value, device = sensor
    yield from check_levels(
        value,
        levels_upper=params.get("levels"),
        metric_name="temp",
        render_func=lambda v: "%.1f °C" % v,
        label="Temperature",
        boundaries=(-273.15, None),
    )
    if device:
        yield Result(state=State.OK, notice="Sensor: %s" % device)


check_plugin_opnsense_temperature = CheckPlugin(
    name="opnsense_temperature",
    sections=["opnsense_system"],
    service_name="OPNsense Temperature %s",
    discovery_function=discover_opnsense_temperature,
    check_function=check_opnsense_temperature,
    check_default_parameters={"levels": ("fixed", (70.0, 80.0))},
    check_ruleset_name="opnsense_temperature",
)
