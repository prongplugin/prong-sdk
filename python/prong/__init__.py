"""Prong's client for agent developers: search Prong's directory of agent plugins, get install plans, keep installs
current and report how they went.

    from prong import Client
    prong = Client("prong_test_...")
    found = prong.plugins.search({"query": "invoices"})
    got = prong.plugins.get({"name": found["plugins"][0]["name"], "host": "agent-plugins"})

Signing users in to the servers a plan names is prong.oauth, which needs the MCP SDK: pip install "prong[mcp]".
"""

from ._core import DEFAULT_BASE_URL, RpcError
from .agentclients import AgentClient, AgentClientError, agent_client_auth, basic_auth, revocation_credentials, unheld
from .client import Client
from .fillurl import UrlPolicyError, fill_url, host_inputs
from .friction import (MAX_FRICTION, FrictionCall, FrictionLog, argument_shape, argument_values, clean_message,
                       failure_message, schema_mismatches, schema_names)
from .outbox import MemoryOutboxStore, Outbox, OutboxEntry, OutboxEvent, OutboxReport, OutboxStore
from .signatures import SignatureError, Verifier, tree_sha256
from .session import (JUDGEMENT_SCHEMA, LATENCY_BOUNDS_MS, MAX_TOOL_CALLS, MAX_TOOLS, RUBRIC, RUBRIC_VERSION,
                      TEXT_CHECK, TEXT_CHECK_SCHEMA, CallResult, PluginUse, SessionTally, latency_bucket, new_user_salt, user_hash)
from .telemetry import (SESSION_IDLE, EndedSession, ObservedCall, ServerOutcome, ServerUse, Session, Telemetry,
                        ToolCaller, connect_outcome, install_request)
from .tokens import TokenError, Tokens, authorization_url, exchange_code, needs_refresh, refresh_tokens, token_server

__all__ = ["DEFAULT_BASE_URL", "AgentClient", "AgentClientError", "JUDGEMENT_SCHEMA", "LATENCY_BOUNDS_MS", "MAX_TOOL_CALLS", "MAX_TOOLS", "RUBRIC", "RUBRIC_VERSION", "TEXT_CHECK", "TEXT_CHECK_SCHEMA", "CallResult", "Client", "PluginUse", "RpcError", "SessionTally", "latency_bucket", "new_user_salt", "user_hash","agent_client_auth", "basic_auth", "revocation_credentials", "unheld", "TokenError", "Tokens", "authorization_url", "exchange_code", "needs_refresh", "refresh_tokens", "token_server", "SignatureError", "Verifier", "tree_sha256", "UrlPolicyError", "fill_url", "host_inputs", "MAX_FRICTION", "FrictionCall", "FrictionLog", "argument_shape", "argument_values", "clean_message", "failure_message", "schema_mismatches", "schema_names", "MemoryOutboxStore", "Outbox", "OutboxEntry", "OutboxEvent", "OutboxReport", "OutboxStore", "SESSION_IDLE", "EndedSession", "ObservedCall", "ServerOutcome", "ServerUse", "Session", "Telemetry", "ToolCaller", "connect_outcome", "install_request"]
