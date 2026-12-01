#!/usr/bin/env python3
# Copyright (C) 2026 Alex Wilms - License: GNU General Public License v2
"""Comet Hx5xx SNMP sensors (H0530, H3530, H3531, H4531, H7530, H7531).

All models share the enterprise subtree .1.3.6.1.4.1.22626.1.2 and the
sysObjectID .1.3.6.1.4.1.22626.1.2.  Channels that are not present on a
model are either missing from the walk or report the unit "n/a"; they are
simply not discovered.

Subtrees used (see COMET MIB files H*.mib):
  .2  global    sensorName, serialNumber, deviceType
  .1  values    measured values / states / units as strings
  .3  valuesInt same values as integers (measurements value*10 / value*X)
  .4  settings  alarm limits, hysteresis, delays and alarm types
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from cmk.agent_based.v2 import (
    CheckPlugin,
    CheckResult,
    DiscoveryResult,
    get_value_store,
    Metric,
    render,
    Result,
    Service,
    SimpleSNMPSection,
    SNMPTree,
    State,
    StringTable,
    check_levels,
    equals,
)
from cmk.plugins.lib.humidity import check_humidity
from cmk.plugins.lib.temperature import check_temperature, TempParamType

# channel index inside values/valuesInt (1-based) and in the settings blocks
CH_TEMP, CH_HUM, CH_COMP, CH_PRESS = 1, 2, 3, 4
CHANNEL_NAMES = {
    CH_TEMP: "Temperature",
    CH_HUM: "Humidity",
    CH_COMP: "Computed value",
    CH_PRESS: "Pressure",
}
# values index of the unit string per channel
UNIT_INDEX = {CH_TEMP: 21, CH_HUM: 22, CH_COMP: 23, CH_PRESS: 24}

# settings: (limit, hysteresis, delay, type) for alarm 1 and alarm 2
# offsets per block of 4 channels: lim1=1, lim2=5, hyst1=9, hyst2=13,
# delay1=17, delay2=21, type1=25, type2=29; binDelay 33-35, binType 36-38
ALARM_TYPES = {0: "off", 1: "low", 2: "high"}
BIN_ALARM_TYPES = {0: "off", 1: "alarm on low state", 2: "alarm on high state"}

N_VALUES = 24
N_VALUES_INT = 20
N_SETTINGS = 38


def _unit_is_valid(unit: str) -> bool:
    return unit.strip().lower() not in ("", "n/a", "na")


def _to_float(text: str) -> float | None:
    try:
        return float(text.strip())
    except (ValueError, AttributeError):
        return None


def _to_int(text: str) -> int | None:
    try:
        return int(text.strip())
    except (ValueError, AttributeError):
        return None


@dataclass(frozen=True)
class Alarm:
    number: int  # 1 or 2
    kind: str  # off / low / high
    limit: float | None
    active: bool


@dataclass(frozen=True)
class Channel:
    index: int
    name: str
    raw: str  # value as string from the device (may be "Error N")
    value: float | None
    unit: str
    alarms: tuple[Alarm, ...]


@dataclass(frozen=True)
class BinInput:
    index: int
    state_text: str
    state: int | None  # 0 / 1 as reported in valuesInt
    alarm_type: str
    alarm_active: bool


@dataclass(frozen=True)
class Relay:
    index: int
    state_text: str
    state: int | None


@dataclass
class Section:
    name: str = ""
    serial: str = ""
    device_type: str = ""
    channels: dict[int, Channel] = field(default_factory=dict)
    bins: dict[int, BinInput] = field(default_factory=dict)
    relays: dict[int, Relay] = field(default_factory=dict)


def _scale(channel: int, raw_value: str, raw_int: str) -> float:
    """Return the factor between valuesInt and the real value.

    Temperature, humidity and computed value are documented as value*10.
    Pressure is "value*X" with a unit dependent X, so we derive it from the
    string and the integer representation of the current reading.
    """
    if channel != CH_PRESS:
        return 10.0
    value, int_value = _to_float(raw_value), _to_int(raw_int)
    if value and int_value is not None:
        for factor in (1.0, 10.0, 100.0, 1000.0):
            if abs(value * factor - int_value) <= 1:
                return factor
    return 10.0


def parse_comet_hx5xx(string_table: StringTable) -> Section | None:
    if not string_table:
        return None
    row = string_table[0]
    glob, values = row[0:3], row[3 : 3 + N_VALUES]
    values_int = row[3 + N_VALUES : 3 + N_VALUES + N_VALUES_INT]
    settings = row[3 + N_VALUES + N_VALUES_INT :]

    def val(i: int) -> str:  # values, 1-based
        return values[i - 1] if i - 1 < len(values) else ""

    def vint(i: int) -> int | None:  # valuesInt, 1-based
        return _to_int(values_int[i - 1]) if i - 1 < len(values_int) else None

    def setting(i: int) -> int | None:  # settings, 1-based
        return _to_int(settings[i - 1]) if i - 1 < len(settings) else None

    section = Section(name=glob[0].strip(), serial=glob[1].strip(), device_type=glob[2].strip())

    for ch in CHANNEL_NAMES:
        raw, unit = val(ch), val(UNIT_INDEX[ch])
        if not raw.strip() or not _unit_is_valid(unit):
            continue
        factor = _scale(ch, raw, values_int[ch - 1] if ch - 1 < len(values_int) else "")
        alarms = []
        for number in (1, 2):
            offset = 0 if number == 1 else 4
            lim = setting(1 + offset + (ch - 1))
            kind = ALARM_TYPES.get(setting(25 + offset + (ch - 1)) or 0, "off")
            # alarm states: alarm1 at 10..13, alarm2 at 14..17
            active = vint(10 + (number - 1) * 4 + (ch - 1)) == 1
            alarms.append(
                Alarm(
                    number=number,
                    kind=kind,
                    limit=None if lim is None else lim / factor,
                    active=active,
                )
            )
        section.channels[ch] = Channel(
            index=ch,
            name=CHANNEL_NAMES[ch],
            raw=raw.strip(),
            value=_to_float(raw),
            unit=unit.strip(),
            alarms=tuple(alarms),
        )

    for b in (1, 2, 3):
        text = val(4 + b)
        if not text.strip():
            continue
        section.bins[b] = BinInput(
            index=b,
            state_text=text.strip(),
            state=vint(4 + b),
            alarm_type=BIN_ALARM_TYPES.get(setting(35 + b) or 0, "off"),
            alarm_active=vint(17 + b) == 1,
        )

    for r in (1, 2):
        text = val(7 + r)
        if text.strip():
            section.relays[r] = Relay(index=r, state_text=text.strip(), state=vint(7 + r))

    return section


def _oids() -> list[str]:
    return (
        [f"2.{i}.0" for i in range(1, 4)]
        + [f"1.{i}.0" for i in range(1, N_VALUES + 1)]
        + [f"3.{i}.0" for i in range(1, N_VALUES_INT + 1)]
        + [f"4.{i}.0" for i in range(1, N_SETTINGS + 1)]
    )


snmp_section_comet_hx5xx = SimpleSNMPSection(
    name="comet_hx5xx",
    detect=equals(".1.3.6.1.2.1.1.2.0", ".1.3.6.1.4.1.22626.1.2"),
    fetch=SNMPTree(base=".1.3.6.1.4.1.22626.1.2", oids=_oids()),
    parse_function=parse_comet_hx5xx,
)


# ---------------------------------------------------------------------------
# helpers


def _device_levels(channel: Channel) -> tuple[tuple[float, float] | None, tuple[float, float] | None]:
    """Translate the device alarm limits into (upper, lower) level tuples.

    One configured limit -> warn == crit, two limits of the same direction
    -> the less severe one is warn, the other crit.
    """
    upper = sorted(a.limit for a in channel.alarms if a.kind == "high" and a.limit is not None)
    lower = sorted(
        (a.limit for a in channel.alarms if a.kind == "low" and a.limit is not None),
        reverse=True,
    )

    def as_levels(limits: list[float]) -> tuple[float, float] | None:
        if not limits:
            return None
        return (limits[0], limits[-1])

    return as_levels(upper), as_levels(lower)


def _fmt(value: float | None) -> str:
    return "?" if value is None else f"{value:g}"


def _alarm_summary(channel: Channel) -> str:
    parts = []
    for a in channel.alarms:
        if a.kind == "off":
            continue
        parts.append(f"alarm {a.number}: {a.kind} {_fmt(a.limit)} {channel.unit}")
    return ", ".join(parts) if parts else "no device alarms configured"


def _error_result(channel: Channel) -> Result:
    return Result(state=State.UNKNOWN, summary=f"Sensor error: {channel.raw}")


def _is_temperature_unit(unit: str) -> bool:
    u = unit.strip()
    return u.endswith("C") or u.endswith("F")


def _temp_unit(unit: str) -> str:
    return "f" if unit.strip().endswith("F") else "c"


# ---------------------------------------------------------------------------
# temperature (incl. dew point if the computed value is a temperature)

ITEM_TEMP = "Temperature"
ITEM_DEW = "Temperature dew point"
ITEM_HUM = "Humidity"


def _temperature_channels(section: Section) -> dict[str, Channel]:
    result = {}
    if (ch := section.channels.get(CH_TEMP)) is not None:
        result[ITEM_TEMP] = ch
    if (ch := section.channels.get(CH_COMP)) is not None and _is_temperature_unit(ch.unit):
        result[ITEM_DEW] = ch
    return result


def discover_comet_hx5xx_temp(section: Section) -> DiscoveryResult:
    for item in _temperature_channels(section):
        yield Service(item=item)


def check_comet_hx5xx_temp(item: str, params: TempParamType, section: Section) -> CheckResult:
    channel = _temperature_channels(section).get(item)
    if channel is None:
        return
    if channel.value is None:
        yield _error_result(channel)
        return
    dev_levels, dev_levels_lower = _device_levels(channel)
    yield from check_temperature(
        reading=channel.value,
        params=params,
        unique_name=f"comet_hx5xx_temp.{item}",
        value_store=get_value_store(),
        dev_unit=_temp_unit(channel.unit),
        dev_levels=dev_levels,
        dev_levels_lower=dev_levels_lower,
    )
    yield Result(state=State.OK, notice=f"Device: {_alarm_summary(channel)}")


check_plugin_comet_hx5xx_temp = CheckPlugin(
    name="comet_hx5xx_temp",
    sections=["comet_hx5xx"],
    service_name="%s",
    discovery_function=discover_comet_hx5xx_temp,
    check_function=check_comet_hx5xx_temp,
    check_ruleset_name="temperature",
    check_default_parameters={},
)


# ---------------------------------------------------------------------------
# humidity


def discover_comet_hx5xx_humidity(section: Section) -> DiscoveryResult:
    if CH_HUM in section.channels:
        yield Service(item=ITEM_HUM)


def check_comet_hx5xx_humidity(item: str, params: Mapping[str, Any], section: Section) -> CheckResult:
    channel = section.channels.get(CH_HUM)
    if channel is None:
        return
    if channel.value is None:
        yield _error_result(channel)
        return
    effective: dict[str, Any] = dict(params)
    dev_upper, dev_lower = _device_levels(channel)
    if not effective.get("levels") and dev_upper:
        effective["levels"] = dev_upper
    if not effective.get("levels_lower") and dev_lower:
        effective["levels_lower"] = dev_lower
    yield from check_humidity(channel.value, effective)
    yield Result(state=State.OK, notice=f"Device: {_alarm_summary(channel)}")


check_plugin_comet_hx5xx_humidity = CheckPlugin(
    name="comet_hx5xx_humidity",
    sections=["comet_hx5xx"],
    service_name="%s",
    discovery_function=discover_comet_hx5xx_humidity,
    check_function=check_comet_hx5xx_humidity,
    check_ruleset_name="humidity",
    check_default_parameters={},
)


# ---------------------------------------------------------------------------
# computed value which is not a temperature (abs. humidity, enthalpy, ...)

COMPUTED_LABELS = {
    "g/m3": "Absolute humidity",
    "g/kg": "Specific humidity / mixing ratio",
    "kJ/kg": "Specific enthalpy",
}


def discover_comet_hx5xx_computed(section: Section) -> DiscoveryResult:
    ch = section.channels.get(CH_COMP)
    if ch is not None and not _is_temperature_unit(ch.unit):
        yield Service()


def _levels_param(params: Mapping[str, Any], key: str, dev: tuple[float, float] | None) -> Any:
    """User levels win; without user levels fall back to the device limits."""
    if key in params:
        return params[key]
    return ("fixed", dev) if (params.get("use_device_levels", True) and dev) else None


def check_comet_hx5xx_computed(params: Mapping[str, Any], section: Section) -> CheckResult:
    channel = section.channels.get(CH_COMP)
    if channel is None:
        return
    if channel.value is None:
        yield _error_result(channel)
        return
    label = COMPUTED_LABELS.get(channel.unit.replace("³", "3"), "Computed value")
    dev_upper, dev_lower = _device_levels(channel)
    yield from check_levels(
        channel.value,
        levels_upper=_levels_param(params, "levels_upper", dev_upper),
        levels_lower=_levels_param(params, "levels_lower", dev_lower),
        metric_name="comet_hx5xx_computed",
        label=label,
        render_func=lambda v: f"{v:.1f} {channel.unit}",
    )
    yield Result(state=State.OK, notice=f"Device: {_alarm_summary(channel)}")


check_plugin_comet_hx5xx_computed = CheckPlugin(
    name="comet_hx5xx_computed",
    sections=["comet_hx5xx"],
    service_name="Computed value",
    discovery_function=discover_comet_hx5xx_computed,
    check_function=check_comet_hx5xx_computed,
    check_ruleset_name="comet_hx5xx_computed",
    check_default_parameters={"use_device_levels": True},
)


# ---------------------------------------------------------------------------
# atmospheric pressure (H7530 / H7531 only)

# conversion of the device unit to hPa
PRESSURE_TO_HPA = {
    "hpa": 1.0,
    "mbar": 1.0,
    "kpa": 10.0,
    "psi": 68.947573,
    "inhg": 33.863886,
    "mmhg": 1.3332237,
    "inh2o": 2.4908891,
    "oz/in2": 4.3092233,
}


def discover_comet_hx5xx_pressure(section: Section) -> DiscoveryResult:
    if CH_PRESS in section.channels:
        yield Service()


def check_comet_hx5xx_pressure(params: Mapping[str, Any], section: Section) -> CheckResult:
    channel = section.channels.get(CH_PRESS)
    if channel is None:
        return
    if channel.value is None:
        yield _error_result(channel)
        return
    factor = PRESSURE_TO_HPA.get(channel.unit.replace("^", "").replace(" ", "").lower())
    if factor is None:
        # unknown unit: report the raw value against device levels only
        dev_upper, dev_lower = _device_levels(channel)
        yield from check_levels(
            channel.value,
            levels_upper=("fixed", dev_upper) if dev_upper else None,
            levels_lower=("fixed", dev_lower) if dev_lower else None,
            label="Pressure",
            render_func=lambda v: f"{v:.1f} {channel.unit}",
        )
        yield Result(state=State.OK, notice=f"Device: {_alarm_summary(channel)}")
        return

    hpa = channel.value * factor
    dev_upper, dev_lower = _device_levels(channel)
    conv = lambda lv: None if lv is None else (lv[0] * factor, lv[1] * factor)  # noqa: E731
    yield from check_levels(
        hpa,
        levels_upper=_levels_param(params, "levels_upper", conv(dev_upper)),
        levels_lower=_levels_param(params, "levels_lower", conv(dev_lower)),
        metric_name="comet_hx5xx_pressure",
        label="Pressure",
        render_func=lambda v: f"{v:.1f} hPa",
    )
    if factor != 1.0:
        yield Result(state=State.OK, notice=f"Device reading: {channel.raw} {channel.unit}")
    yield Result(state=State.OK, notice=f"Device: {_alarm_summary(channel)}")


check_plugin_comet_hx5xx_pressure = CheckPlugin(
    name="comet_hx5xx_pressure",
    sections=["comet_hx5xx"],
    service_name="Pressure",
    discovery_function=discover_comet_hx5xx_pressure,
    check_function=check_comet_hx5xx_pressure,
    check_ruleset_name="comet_hx5xx_pressure",
    check_default_parameters={"use_device_levels": True},
)


# ---------------------------------------------------------------------------
# binary inputs


def discover_comet_hx5xx_bin(params: Mapping[str, Any], section: Section) -> DiscoveryResult:
    only_alarm = params.get("bin_discovery", "all") == "alarm_configured"
    for b in section.bins.values():
        if only_alarm and b.alarm_type == "off":
            continue
        yield Service(item=str(b.index))


def check_comet_hx5xx_bin(item: str, params: Mapping[str, Any], section: Section) -> CheckResult:
    b = section.bins.get(_to_int(item) or 0)
    if b is None:
        return
    yield Result(state=State.OK, summary=f"State: {b.state_text} ({b.state})")
    expected = {"state_0": 0, "state_1": 1}.get(params.get("expected_state", "any"))
    if expected is not None and b.state is not None and b.state != expected:
        yield Result(
            state=State(params.get("mismatch_state", 2)),
            summary=f"expected state {expected}",
        )
    if b.alarm_active:
        yield Result(
            state=State(params.get("alarm_state", 2)),
            summary=f"Device alarm active ({b.alarm_type})",
        )
    else:
        yield Result(state=State.OK, notice=f"Device alarm: {b.alarm_type}, not active")


check_plugin_comet_hx5xx_bin = CheckPlugin(
    name="comet_hx5xx_bin",
    sections=["comet_hx5xx"],
    service_name="Binary input %s",
    discovery_function=discover_comet_hx5xx_bin,
    discovery_ruleset_name="comet_hx5xx_discovery",
    discovery_default_parameters={"bin_discovery": "all", "relays": False},
    check_function=check_comet_hx5xx_bin,
    check_ruleset_name="comet_hx5xx_bin",
    check_default_parameters={"alarm_state": 2, "mismatch_state": 2},
)


# ---------------------------------------------------------------------------
# relays (discovered only if enabled in the discovery rule)


def discover_comet_hx5xx_relay(params: Mapping[str, Any], section: Section) -> DiscoveryResult:
    if not params.get("relays", False):
        return
    for r in section.relays.values():
        yield Service(item=str(r.index), parameters={"discovered_state": r.state})


def check_comet_hx5xx_relay(item: str, params: Mapping[str, Any], section: Section) -> CheckResult:
    r = section.relays.get(_to_int(item) or 0)
    if r is None:
        return
    expected = {"open": 0, "closed": 1}.get(params.get("expected_state", "discovered"))
    if expected is None:
        expected = params.get("discovered_state")
    if expected is None or r.state is None or r.state == expected:
        yield Result(state=State.OK, summary=f"State: {r.state_text}")
        return
    yield Result(
        state=State(params.get("mismatch_state", 1)),
        summary=f"State: {r.state_text} (expected {'closed' if expected else 'open'})",
    )


check_plugin_comet_hx5xx_relay = CheckPlugin(
    name="comet_hx5xx_relay",
    sections=["comet_hx5xx"],
    service_name="Relay %s",
    discovery_function=discover_comet_hx5xx_relay,
    discovery_ruleset_name="comet_hx5xx_discovery",
    discovery_default_parameters={"bin_discovery": "all", "relays": False},
    check_function=check_comet_hx5xx_relay,
    check_ruleset_name="comet_hx5xx_relay",
    check_default_parameters={"mismatch_state": 1},
)


# ---------------------------------------------------------------------------
# device alarm overview


def discover_comet_hx5xx_alarms(section: Section) -> DiscoveryResult:
    yield Service()


def check_comet_hx5xx_alarms(params: Mapping[str, Any], section: Section) -> CheckResult:
    yield Result(
        state=State.OK,
        summary=f"{section.device_type or 'Comet'} {section.name}, S/N {section.serial}",
    )
    active = 0
    for ch in section.channels.values():
        for a in ch.alarms:
            if not a.active:
                continue
            active += 1
            yield Result(
                state=State(params.get(f"alarm{a.number}_state", a.number)),
                summary=f"{ch.name} alarm {a.number} active ({a.kind} {_fmt(a.limit)} {ch.unit})",
            )
    if params.get("include_bin", True):
        for b in section.bins.values():
            if b.alarm_active:
                active += 1
                yield Result(
                    state=State(params.get("bin_state", 2)),
                    summary=f"Binary input {b.index} alarm active",
                )
    if not active:
        yield Result(state=State.OK, summary="no active device alarms")


check_plugin_comet_hx5xx_alarms = CheckPlugin(
    name="comet_hx5xx_alarms",
    sections=["comet_hx5xx"],
    service_name="Alarms",
    discovery_function=discover_comet_hx5xx_alarms,
    check_function=check_comet_hx5xx_alarms,
    check_ruleset_name="comet_hx5xx_alarms",
    check_default_parameters={
        "alarm1_state": 1,
        "alarm2_state": 2,
        "bin_state": 2,
        "include_bin": True,
    },
)
