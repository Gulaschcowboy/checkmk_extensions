#!/usr/bin/env python3
"""Server-side call: build the agent_opnsense command line from the ruleset."""
from collections.abc import Iterable
from pydantic import BaseModel

from cmk.server_side_calls.v1 import (
    HostConfig,
    Secret,
    SpecialAgentCommand,
    SpecialAgentConfig,
)


class OPNsenseParams(BaseModel):
    api_key: Secret
    api_secret: Secret
    port: int = 8443
    no_cert_check: bool = True
    timeout: int = 20
    audit_interval: int = 360
    firmware_check_interval: int = 120


def _commands(params: OPNsenseParams, host_config: HostConfig
              ) -> Iterable[SpecialAgentCommand]:
    # Credentials are passed as password store references; the core
    # substitutes "<id>:<file>" and the agent decrypts them itself, so the
    # secrets never appear in the process list or the fetcher configuration.
    args: list = [
        "--api-key-id", params.api_key,
        "--api-secret-id", params.api_secret,
        "--port", str(params.port),
        "--timeout", str(params.timeout),
        "--audit-interval", str(params.audit_interval),
        "--firmware-check-interval", str(params.firmware_check_interval),
    ]
    if params.no_cert_check:
        args.append("--no-cert-check")
    args.append(host_config.primary_ip_config.address)
    yield SpecialAgentCommand(command_arguments=args)


special_agent_opnsense = SpecialAgentConfig(
    name="opnsense",
    parameter_parser=OPNsenseParams.model_validate,
    commands_function=_commands,
)
