#!/usr/bin/env python3
# Copyright (C) 2026 Alex Wilms - License: GNU General Public License v2
"""Rulesets for the Comet Hx5xx SNMP checks.

Temperature and humidity use the built-in "temperature" / "humidity"
rulesets; only the Comet specific checks get their own rulesets here.
"""

from cmk.rulesets.v1 import Help, Label, Title
from cmk.rulesets.v1.form_specs import (
    BooleanChoice,
    DefaultValue,
    DictElement,
    Dictionary,
    Float,
    LevelDirection,
    ServiceState,
    SimpleLevels,
    SingleChoice,
    SingleChoiceElement,
)
from cmk.rulesets.v1.rule_specs import (
    CheckParameters,
    DiscoveryParameters,
    HostAndItemCondition,
    HostCondition,
    Topic,
)

_DEVICE_LEVELS_HELP = Help(
    "If no levels are configured here, the alarm limits configured on the "
    "Comet device itself (alarm 1/2 of type high or low) are used. One limit "
    "results in WARN and CRIT at the same value, two limits in the same "
    "direction become WARN (less severe) and CRIT (more severe)."
)


def _use_device_levels() -> DictElement:
    return DictElement(
        required=False,
        parameter_form=BooleanChoice(
            title=Title("Fall back to device alarm limits"),
            label=Label("use the alarm limits configured on the device"),
            help_text=_DEVICE_LEVELS_HELP,
            prefill=DefaultValue(True),
        ),
    )


def _levels(direction: LevelDirection, unit: str = "") -> SimpleLevels:
    return SimpleLevels(
        title=Title("Upper levels") if direction is LevelDirection.UPPER else Title("Lower levels"),
        level_direction=direction,
        form_spec_template=Float(unit_symbol=unit),
        prefill_fixed_levels=DefaultValue((0.0, 0.0)),
    )


# --- computed value (absolute humidity, enthalpy, ...) ---------------------


def _computed_form() -> Dictionary:
    return Dictionary(
        help_text=Help(
            "Levels for the computed value of a Comet Hx5xx sensor if it is "
            "not a temperature (absolute humidity, specific humidity, mixing "
            "ratio or specific enthalpy). Levels are given in the unit "
            "configured on the device. A computed dew point is checked with "
            "the generic temperature ruleset."
        ),
        elements={
            "levels_upper": DictElement(required=False, parameter_form=_levels(LevelDirection.UPPER)),
            "levels_lower": DictElement(required=False, parameter_form=_levels(LevelDirection.LOWER)),
            "use_device_levels": _use_device_levels(),
        },
    )


rule_spec_comet_hx5xx_computed = CheckParameters(
    name="comet_hx5xx_computed",
    title=Title("Comet Hx5xx computed value"),
    topic=Topic.ENVIRONMENTAL,
    parameter_form=_computed_form,
    condition=HostCondition(),
)


# --- pressure ---------------------------------------------------------------


def _pressure_form() -> Dictionary:
    return Dictionary(
        help_text=Help(
            "Levels for the atmospheric pressure of Comet H7530/H7531 sensors. "
            "The device value is converted to hPa."
        ),
        elements={
            "levels_upper": DictElement(
                required=False, parameter_form=_levels(LevelDirection.UPPER, "hPa")
            ),
            "levels_lower": DictElement(
                required=False, parameter_form=_levels(LevelDirection.LOWER, "hPa")
            ),
            "use_device_levels": _use_device_levels(),
        },
    )


rule_spec_comet_hx5xx_pressure = CheckParameters(
    name="comet_hx5xx_pressure",
    title=Title("Comet Hx5xx atmospheric pressure"),
    topic=Topic.ENVIRONMENTAL,
    parameter_form=_pressure_form,
    condition=HostCondition(),
)


# --- binary inputs ----------------------------------------------------------


def _bin_form() -> Dictionary:
    return Dictionary(
        elements={
            "alarm_state": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("State if the device reports an alarm on this input"),
                    prefill=DefaultValue(ServiceState.CRIT),
                ),
            ),
            "expected_state": DictElement(
                required=False,
                parameter_form=SingleChoice(
                    title=Title("Expected input state"),
                    help_text=Help(
                        "Independent of the device alarm configuration you can "
                        "define the expected state of the input. The state "
                        "texts are configured on the device."
                    ),
                    elements=[
                        SingleChoiceElement(name="any", title=Title("any state")),
                        SingleChoiceElement(name="state_0", title=Title("state 0 (low)")),
                        SingleChoiceElement(name="state_1", title=Title("state 1 (high)")),
                    ],
                    prefill=DefaultValue("any"),
                ),
            ),
            "mismatch_state": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("State if the input differs from the expected state"),
                    prefill=DefaultValue(ServiceState.CRIT),
                ),
            ),
        }
    )


rule_spec_comet_hx5xx_bin = CheckParameters(
    name="comet_hx5xx_bin",
    title=Title("Comet Hx5xx binary inputs"),
    topic=Topic.ENVIRONMENTAL,
    parameter_form=_bin_form,
    condition=HostAndItemCondition(item_title=Title("Binary input number")),
)


# --- relays -----------------------------------------------------------------


def _relay_form() -> Dictionary:
    return Dictionary(
        elements={
            "expected_state": DictElement(
                required=False,
                parameter_form=SingleChoice(
                    title=Title("Expected relay state"),
                    elements=[
                        SingleChoiceElement(
                            name="discovered", title=Title("state found during discovery")
                        ),
                        SingleChoiceElement(name="open", title=Title("open")),
                        SingleChoiceElement(name="closed", title=Title("closed")),
                    ],
                    prefill=DefaultValue("discovered"),
                ),
            ),
            "mismatch_state": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("State if the relay differs from the expected state"),
                    prefill=DefaultValue(ServiceState.WARN),
                ),
            ),
        }
    )


rule_spec_comet_hx5xx_relay = CheckParameters(
    name="comet_hx5xx_relay",
    title=Title("Comet Hx5xx relays"),
    topic=Topic.ENVIRONMENTAL,
    parameter_form=_relay_form,
    condition=HostAndItemCondition(item_title=Title("Relay number")),
)


# --- device alarm overview --------------------------------------------------


def _alarms_form() -> Dictionary:
    return Dictionary(
        elements={
            "alarm1_state": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("State for an active alarm 1"),
                    prefill=DefaultValue(ServiceState.WARN),
                ),
            ),
            "alarm2_state": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("State for an active alarm 2"),
                    prefill=DefaultValue(ServiceState.CRIT),
                ),
            ),
            "include_bin": DictElement(
                required=False,
                parameter_form=BooleanChoice(
                    title=Title("Binary input alarms"),
                    label=Label("include alarms of the binary inputs"),
                    prefill=DefaultValue(True),
                ),
            ),
            "bin_state": DictElement(
                required=False,
                parameter_form=ServiceState(
                    title=Title("State for an active binary input alarm"),
                    prefill=DefaultValue(ServiceState.CRIT),
                ),
            ),
        }
    )


rule_spec_comet_hx5xx_alarms = CheckParameters(
    name="comet_hx5xx_alarms",
    title=Title("Comet Hx5xx device alarms"),
    topic=Topic.ENVIRONMENTAL,
    parameter_form=_alarms_form,
    condition=HostCondition(),
)


# --- discovery --------------------------------------------------------------


def _discovery_form() -> Dictionary:
    return Dictionary(
        elements={
            "bin_discovery": DictElement(
                required=False,
                parameter_form=SingleChoice(
                    title=Title("Binary inputs"),
                    elements=[
                        SingleChoiceElement(name="all", title=Title("discover all inputs")),
                        SingleChoiceElement(
                            name="alarm_configured",
                            title=Title("only inputs with an alarm configured on the device"),
                        ),
                    ],
                    prefill=DefaultValue("all"),
                ),
            ),
            "relays": DictElement(
                required=False,
                parameter_form=BooleanChoice(
                    title=Title("Relays"),
                    label=Label("discover relay outputs re1/re2"),
                    prefill=DefaultValue(False),
                ),
            ),
        }
    )


rule_spec_comet_hx5xx_discovery = DiscoveryParameters(
    name="comet_hx5xx_discovery",
    title=Title("Comet Hx5xx discovery"),
    topic=Topic.ENVIRONMENTAL,
    parameter_form=_discovery_form,
)
