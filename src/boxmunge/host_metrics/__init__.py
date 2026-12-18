# SPDX-License-Identifier: Apache-2.0
"""Live box metrics: CPU, memory, network and disk, box-wide and per project.

procfs reads the box's kernel counters, cgroups each project's containers,
samples turns two readings into one sample of rates, and sampler keeps one
shared sampling thread and its ring buffer per process. A source that cannot
be read is a Missing with the reason, never a zero.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Missing:
    """A counter that could not be read, and why."""

    reason: str
