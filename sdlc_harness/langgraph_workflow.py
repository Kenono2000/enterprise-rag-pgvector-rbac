"""
sdlc_harness/langgraph_workflow.py (Backward compatibility shim)
Forwards to agent.workflow.LangGraphSDLCWorkflow.
"""

from agent.workflow import (
    AgentState,
    LangGraphSDLCWorkflow,
    PatchProposal,
    PayloadPatchAgent,
)

__all__ = ["LangGraphSDLCWorkflow", "PatchProposal", "PayloadPatchAgent", "AgentState"]
