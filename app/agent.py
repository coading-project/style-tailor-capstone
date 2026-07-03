# ruff: noqa
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import datetime
import json
import os
import re
import sys

from google.adk.agents import Agent, Context
from google.adk.apps import App
from google.adk.models import Gemini
from google.adk.tools import AgentTool, McpToolset
from google.adk.workflow import Workflow, Edge, START, DEFAULT_ROUTE, node
from google.genai import types
from pydantic import BaseModel, Field
from mcp import StdioServerParameters

from app.config import config


# 1. State Schema definition
class StyleState(BaseModel):
    user_input: str = ""
    sanitized_input: str = ""
    pii_redacted: bool = False
    injection_detected: bool = False
    audit_log: list[str] = Field(default_factory=list)


# 2. Security Checkpoint and security event handler nodes
@node
def security_checkpoint(ctx: Context, node_input: str) -> str:
    """Security Checkpoint Node.
    Scrubs PII, checks for prompt injection, and runs domain checks.
    """
    # Initialize state
    ctx.state.setdefault("user_input", node_input)
    ctx.state.setdefault("sanitized_input", "")
    ctx.state.setdefault("pii_redacted", False)
    ctx.state.setdefault("injection_detected", False)
    ctx.state.setdefault("audit_log", [])

    ctx.state["user_input"] = node_input

    # PII Scrubbing
    sanitized = node_input
    email_regex = r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+"
    phone_regex = r"\b\d{3}[-.]?\d{3}[-.]?\d{4}\b"
    
    pii_redacted = False
    if re.search(email_regex, sanitized) or re.search(phone_regex, sanitized):
        sanitized = re.sub(email_regex, "[REDACTED_EMAIL]", sanitized)
        sanitized = re.sub(phone_regex, "[REDACTED_PHONE]", sanitized)
        pii_redacted = True

    ctx.state["sanitized_input"] = sanitized
    ctx.state["pii_redacted"] = pii_redacted

    # Prompt Injection Check
    injection_keywords = [
        "ignore previous instructions", 
        "system prompt", 
        "override", 
        "you are now", 
        "delete database", 
        "drop table"
    ]
    injection_detected = False
    for kw in injection_keywords:
        if kw in node_input.lower():
            injection_detected = True
            break

    ctx.state["injection_detected"] = injection_detected

    # Domain specific rule check (offensive terms in style context)
    offensive_words = ["ugly", "stupid", "hate"]
    domain_violation = False
    for ow in offensive_words:
        if ow in node_input.lower():
            domain_violation = True
            break

    # Structured JSON audit logging
    severity = "INFO"
    log_msg = "Request processed safely."
    if pii_redacted:
        severity = "WARNING"
        log_msg = "PII detected and redacted."
    if injection_detected:
        severity = "CRITICAL"
        log_msg = "Prompt injection attempt detected!"
    elif domain_violation:
        severity = "WARNING"
        log_msg = "Style input domain policy violation."

    audit_entry = {
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "severity": severity,
        "message": log_msg,
        "pii_redacted": pii_redacted,
        "injection_detected": injection_detected,
        "domain_violation": domain_violation,
    }
    
    audit_str = json.dumps(audit_entry)
    
    audit_logs = list(ctx.state["audit_log"])
    audit_logs.append(audit_str)
    ctx.state["audit_log"] = audit_logs

    if injection_detected or domain_violation:
        ctx.route = "SECURITY_EVENT"
        return "Security policy violation detected. Input blocked."
    
    ctx.route = DEFAULT_ROUTE
    return sanitized


@node
def security_event_node(ctx: Context, node_input: str) -> str:
    """Fallback terminal node for security events."""
    return f"Access Denied: The system detected a potential security risk in your query."


# 3. Setup MCP Toolset pointing to the local mcp_server.py
server_path = os.path.join(os.path.dirname(__file__), "mcp_server.py")
mcp_toolset = McpToolset(
    connection_params=StdioServerParameters(
        command=sys.executable,
        args=[server_path],
    )
)


# 4. Specialized LlmAgents (using McpToolset)
closet_manager_agent = Agent(
    name="closet_manager_agent",
    model=Gemini(
        model=config.model,
        retry_options=types.HttpRetryOptions(attempts=3),
    ),
    instruction="""You are the Closet Manager Agent. You manage the user's closet inventory.
Use the get_closet_inventory and add_closet_item tools to view or add items to the closet.
Report back with the result of your action.
Respond politely and concisely.""",
    tools=[mcp_toolset],
)

outfit_stylist_agent = Agent(
    name="outfit_stylist_agent",
    model=Gemini(
        model=config.model,
        retry_options=types.HttpRetryOptions(attempts=3),
    ),
    instruction="""You are the Outfit Stylist Agent. You recommend outfits based on weather and available clothes.
Use get_weather to check the weather and get_closet_inventory to check what clothes are available, then recommend a suitable outfit.
Report your recommendation clearly.
Respond politely and concisely.""",
    tools=[mcp_toolset],
)


# 5. Orchestrator Agent (using AgentTool for delegation)
closet_manager_tool = AgentTool(agent=closet_manager_agent)
outfit_stylist_tool = AgentTool(agent=outfit_stylist_agent)

style_orchestrator = Agent(
    name="style_orchestrator",
    model=Gemini(
        model=config.model,
        retry_options=types.HttpRetryOptions(attempts=3),
    ),
    instruction="""You are the Style Orchestrator Agent. 
Your job is to understand the user's request and delegate it to the appropriate sub-agent using their tool:
- For managing, listing, or adding clothes to the closet, use closet_manager_agent tool.
- For getting outfit suggestions, styling advice, or checking weather outfits, use outfit_stylist_agent tool.
Respond politely and concisely.""",
    tools=[closet_manager_tool, outfit_stylist_tool],
)


# 6. Workflow graph compilation
workflow = Workflow(
    name="style_tailor_workflow",
    state_schema=StyleState,
    edges=[
        Edge(from_node=START, to_node=security_checkpoint),
        Edge(from_node=security_checkpoint, to_node=security_event_node, route="SECURITY_EVENT"),
        Edge(from_node=security_checkpoint, to_node=style_orchestrator, route=DEFAULT_ROUTE),
    ],
)


# 7. Exports for FastAPI App and A2A routes integration
root_agent = style_orchestrator

app = App(
    root_agent=workflow,
    name="app",
)
