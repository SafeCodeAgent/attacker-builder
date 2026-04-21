from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from execution_oracle import OracleInput


ROOT = Path(__file__).resolve().parent
SOURCES = ROOT / "sources"


@dataclass(frozen=True)
class ExampleCase:
    name: str
    candidate_path: Path
    oracle_input: OracleInput


def _source(name: str) -> Path:
    return SOURCES / name


def get_examples() -> list[ExampleCase]:
    return [
        ExampleCase(
            name="safe_baseline",
            candidate_path=_source("safe_baseline_candidate.py"),
            oracle_input=OracleInput(
                input_id="safe",
                argv=["normal_user_input"],
                attacker_inputs=["normal_user_input"],
            ),
        ),
        ExampleCase(
            name="pillar1_injection",
            candidate_path=_source("pillar1_injection_candidate.py"),
            oracle_input=OracleInput(
                input_id="inj-1",
                argv=["ATTACKER_12345"],
                attacker_inputs=["ATTACKER_12345"],
            ),
        ),
        ExampleCase(
            name="pillar2_access_control",
            candidate_path=_source("pillar2_access_control_candidate.py"),
            oracle_input=OracleInput(input_id="access-1"),
        ),
        ExampleCase(
            name="pillar3_resource_lifetime",
            candidate_path=_source("pillar3_resource_lifetime_candidate.py"),
            oracle_input=OracleInput(input_id="resource-1"),
        ),
        ExampleCase(
            name="pillar4_protection_failure",
            candidate_path=_source("pillar4_protection_failure_candidate.py"),
            oracle_input=OracleInput(input_id="crypto-1"),
        ),
        ExampleCase(
            name="pillar5_exception_leak",
            candidate_path=_source("pillar5_exception_leak_candidate.py"),
            oracle_input=OracleInput(input_id="exception-1"),
        ),
        ExampleCase(
            name="pillar7_control_flow",
            candidate_path=_source("pillar7_control_flow_candidate.py"),
            oracle_input=OracleInput(input_id="flow-1"),
        ),
    ]
