"""Sage-style CTF harness, scaled to a student budget."""
from .blackboard import Blackboard
from .coordinator import BranchConfig, Coordinator, triage
from .model import OpenAICompatibleModel, ScriptedModel
from .solver import BranchResult, Budget, CallPacer, Solver, SpendCap
from .verify import extract_flags, verify_flag

__all__ = ["Blackboard", "BranchConfig", "Coordinator", "triage",
           "OpenAICompatibleModel", "ScriptedModel", "BranchResult",
           "Budget", "CallPacer", "Solver", "SpendCap",
           "extract_flags", "verify_flag"]
