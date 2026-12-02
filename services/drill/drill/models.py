"""Pydantic request models for the drill API."""

from __future__ import annotations

from typing import List, Optional

from pydantic import BaseModel, Field

from .pkiman import VALID_ROOT_IDS
from .probe import CHAIN_KEYS


class TrustUpdate(BaseModel):
    roots: List[str] = Field(..., description="Root ids the group trusts now: subset of ['old','new']")

    def validate_roots(self) -> List[str]:
        for r in self.roots:
            if r not in VALID_ROOT_IDS:
                raise ValueError(f"invalid root id {r!r}; allowed: {list(VALID_ROOT_IDS)}")
        return self.roots


class GroupCreate(BaseModel):
    id: Optional[str] = Field(default=None, description="Optional stable group id (slug)")
    name: str = Field(..., min_length=1, max_length=80)
    roots: List[str] = Field(default_factory=list)
    description: str = ""


class RegistrationUpdate(BaseModel):
    registered: bool


class ProbeRequest(BaseModel):
    chains: List[str] = Field(default_factory=lambda: ["current", "candidate"])
    group_ids: Optional[List[str]] = Field(
        default=None, description="Groups to probe; default: every registered group"
    )
    save: bool = True


class SwitchRequest(BaseModel):
    target: str = Field(default="candidate", description="Chain to enable: candidate (default) or current")


class RollbackRequest(BaseModel):
    force: bool = Field(default=False, description="Emergency rollback even if the gate reports failures")


class OcspRevokeRequest(BaseModel):
    cert: Optional[str] = Field(
        default=None,
        description="Certificate selector: chain id 'current'/'candidate', or the leaf serial (decimal/0xhex)",
    )
    serial: Optional[str] = Field(default=None, description="Explicit leaf serial number (decimal/0xhex)")
    reason: str = Field(
        default="unspecified",
        description="OCSP/CRL reason: unspecified|key-compromise|ca-compromise|"
        "affiliation-changed|superseded|cessation-of-operation|certificate-hold|"
        "remove-from-crl|privilege-withdrawn|aa-compromise",
    )
    note: str = Field(default="", max_length=500, description="Optional operator note recorded with the revocation")


class OcspFaultRequest(BaseModel):
    chain: str = Field(..., description="Chain to inject a signing fault into: 'current' or 'candidate'")
    fault: str = Field(
        default="sign_error",
        description="Fault to inject ('sign_error'); use 'none'/'clear' to remove the fault",
    )


def validate_chains(chains: List[str]) -> List[str]:
    if not chains:
        raise ValueError("at least one chain is required")
    for c in chains:
        if c not in CHAIN_KEYS:
            raise ValueError(f"invalid chain {c!r}; allowed: {list(CHAIN_KEYS)}")
    # de-duplicate preserving order
    seen: List[str] = []
    for c in chains:
        if c not in seen:
            seen.append(c)
    return seen
