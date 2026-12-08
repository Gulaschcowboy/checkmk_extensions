#!/usr/bin/env python3
# Copyright (C) 2026 Alex Wilms - License: GNU General Public License v2
"""HW/SW inventory of the operating system version of FS.COM switches (FSOS).

FSOS reports its version in entPhysicalFirmwareRev of the chassis entity
(ENTITY-MIB), not in sysDescr. The built-in ENTITY-MIB inventory only reads
entPhysicalSoftwareRev, which holds a different value on these switches.
This plugin writes the FSOS version to "software.os".
"""

from collections.abc import Sequence

from cmk.agent_based.v2 import (
    all_of,
    Attributes,
    exists,
    InventoryPlugin,
    InventoryResult,
    SimpleSNMPSection,
    SNMPTree,
    startswith,
    StringTable,
)

_ENT_CLASS_CHASSIS = "3"

Section = Sequence[str]  # firmware revisions of all chassis entities, in order


def parse_fs_switch_entity(string_table: StringTable) -> Section | None:
    versions = [
        firmware.strip()
        for ent_class, firmware in string_table
        if ent_class == _ENT_CLASS_CHASSIS and firmware.strip()
    ]
    return versions or None


snmp_section_fs_switch_entity = SimpleSNMPSection(
    name="fs_switch_entity",
    detect=all_of(
        startswith(".1.3.6.1.2.1.1.2.0", ".1.3.6.1.4.1.52642."),
        exists(".1.3.6.1.4.1.52642.1.1.1.888.2.2.0"),
    ),
    fetch=SNMPTree(
        base=".1.3.6.1.2.1.47.1.1.1.1",
        oids=[
            "5",  # entPhysicalClass
            "9",  # entPhysicalFirmwareRev
        ],
    ),
    parse_function=parse_fs_switch_entity,
)


def inventory_fs_switch_entity(section: Section) -> InventoryResult:
    # In a stack every member reports its own version; normally they are equal.
    versions = list(dict.fromkeys(section))
    yield Attributes(
        path=["software", "os"],
        inventory_attributes={
            "vendor": "FS.COM",
            "name": "FSOS",
            "version": ", ".join(versions),
        },
    )


inventory_plugin_fs_switch_entity = InventoryPlugin(
    name="fs_switch_entity",
    inventory_function=inventory_fs_switch_entity,
)
