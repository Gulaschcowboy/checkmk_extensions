#!/usr/bin/env python3
# Copyright (C) 2026 Alex Wilms - License: GNU General Public License v2

from cmk.graphing.v1 import Title
from cmk.graphing.v1.graphs import Graph
from cmk.graphing.v1.metrics import AutoPrecision, Color, DecimalNotation, Metric, Unit
from cmk.graphing.v1.perfometers import Closed, FocusRange, Open, Perfometer

UNIT_HPA = Unit(DecimalNotation("hPa"), AutoPrecision(1))
UNIT_NONE = Unit(DecimalNotation(""), AutoPrecision(2))

metric_comet_hx5xx_pressure = Metric(
    name="comet_hx5xx_pressure",
    title=Title("Atmospheric pressure"),
    unit=UNIT_HPA,
    color=Color.ORANGE,
)

metric_comet_hx5xx_computed = Metric(
    name="comet_hx5xx_computed",
    title=Title("Computed value"),
    unit=UNIT_NONE,
    color=Color.CYAN,
)

perfometer_comet_hx5xx_pressure = Perfometer(
    name="comet_hx5xx_pressure",
    focus_range=FocusRange(Closed(800), Open(1100)),
    segments=["comet_hx5xx_pressure"],
)

perfometer_comet_hx5xx_computed = Perfometer(
    name="comet_hx5xx_computed",
    focus_range=FocusRange(Closed(0), Open(30)),
    segments=["comet_hx5xx_computed"],
)

graph_comet_hx5xx_pressure = Graph(
    name="comet_hx5xx_pressure",
    title=Title("Atmospheric pressure"),
    simple_lines=["comet_hx5xx_pressure"],
)
