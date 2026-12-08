"""Protocole MCP : JSON-RPC 2.0, sous-ensemble sans état (pas de session, pas de flux SSE).

Méthodes : initialize, ping, tools/list, tools/call et les notifications (sans réponse).
Chaque appel d'outil est noté dans mcp_audit (sans la réponse).
"""
from __future__ import annotations

import json
import time
from datetime import timedelta

from . import oauth, registry

SERVER_INFO = {"name": "check-trade", "title": "Check Trade (dépenses perso)", "version": "1.0.0"}
PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")
INSTRUCTIONS = (
    "Personal spending data of ONE person (Belgium, amounts in EUR, French category names with emoji). "
    "Sources: Trade Republic transactions (synced) and Belfius bank statements (account 'belfius', imported from PDF "
    "statements the user attaches, with `import_transactions`). Start with `get_overview`. "
    "Expenses exclude cancelled/internal transactions and the internal-transfer category, exactly like the app. "
    "To help classify: call `list_uncategorized`, propose a category for each merchant (use exact names from "
    "`list_categories`), ask the user when a merchant is ambiguous, then call `set_merchant_categories` with "
    "dry_run=true to show the effect and only after the user confirms call it again with dry_run=false. "
    "To import a statement: read all its lines and both balances, call `import_transactions` with dry_run=true, "
    "show the result, and import with dry_run=false only after the user confirms. "
    "For advice and budgets: `get_budgets` shows budget vs spending; propose monthly budgets from the 6-month "
    "averages and the user's goals, show them with `set_budgets` dry_run=true, save after confirmation. "
    "Answer the user in French."
)
CALLS_PER_HOUR = 600
PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS = -32700, -32600, -32601, -32602


def _error(msg_id, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def _result(msg_id, result: dict) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def handle(conn, message, ctx: dict, logger=None) -> dict | None:
    """Un message JSON-RPC → la réponse, ou None (notification)."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return _error(None, INVALID_REQUEST, "invalid JSON-RPC message")
    method, msg_id = message.get("method"), message.get("id")
    if method is None or "id" not in message:
        return None
    if not isinstance(method, str):
        return _error(msg_id, INVALID_REQUEST, "invalid method")
    if (msg_id is not None and not isinstance(msg_id, (str, int))) or isinstance(msg_id, bool):
        return _error(None, INVALID_REQUEST, "invalid id")
    params = message.get("params") or {}
    if not isinstance(params, dict):
        return _error(msg_id, INVALID_PARAMS, "params must be an object")

    if method == "initialize":
        asked = params.get("protocolVersion")
        return _result(msg_id, {
            "protocolVersion": asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0],
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": SERVER_INFO,
            "instructions": INSTRUCTIONS,
        })
    if method == "ping":
        return _result(msg_id, {})
    if method == "tools/list":
        oauth.touch_grant(conn, ctx["grant_id"])
        return _result(msg_id, {"tools": [t.describe() for t in registry.all_tools()]})
    if method == "tools/call":
        return _call(conn, msg_id, params, ctx, logger)
    return _error(msg_id, METHOD_NOT_FOUND, f"method not found: {method}"[:100])


def _text_result(msg_id, payload: dict, is_error: bool = False) -> dict:
    text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), default=str)
    result = {"content": [{"type": "text", "text": text}], "isError": is_error}
    if not is_error:
        result["structuredContent"] = payload
    return _result(msg_id, result)


def log_call(conn, ctx: dict, tool: str, status: str, started: float, args, detail: str = "") -> None:
    try:
        raw = json.dumps(args, ensure_ascii=False, default=str)[:1000] if args else ""
    except (TypeError, ValueError):
        raw = ""
    with conn:
        conn.execute(
            "INSERT INTO mcp_audit (grant_id, tool, args, status, duration_ms, detail) VALUES (?, ?, ?, ?, ?, ?)",
            (ctx.get("grant_id"), tool[:64], raw, status, int((time.monotonic() - started) * 1000), detail[:500]),
        )


def over_quota(conn, ctx: dict) -> bool:
    since = oauth.fmt(oauth.utcnow() - timedelta(hours=1))
    n = conn.execute("SELECT COUNT(*) FROM mcp_audit WHERE grant_id = ? AND created_at >= ?",
                     (ctx["grant_id"], since)).fetchone()[0]
    return n >= CALLS_PER_HOUR


def _call(conn, msg_id, params: dict, ctx: dict, logger) -> dict:
    name, args = params.get("name"), params.get("arguments")
    if not isinstance(name, str) or not name or len(name) > 64:
        return _error(msg_id, INVALID_PARAMS, "invalid tool name")
    tool = registry.get(name)
    started = time.monotonic()
    if tool is None:
        return _error(msg_id, INVALID_PARAMS, f"unknown tool: {name}")
    if over_quota(conn, ctx):
        log_call(conn, ctx, name, "limited", started, args)
        return _text_result(msg_id, {"error": f"Rate limit reached ({CALLS_PER_HOUR} calls per hour)."}, True)
    try:
        clean = registry.validate(tool.input_schema, args)
        payload = tool.handler(conn, clean, ctx)
    except registry.ToolError as exc:
        log_call(conn, ctx, name, "error", started, args, str(exc))
        return _text_result(msg_id, {"error": str(exc)}, True)
    except Exception:  # noqa: BLE001 - jamais de trace interne vers le client
        if logger is not None:
            logger.exception("outil MCP %s en échec", name)
        conn.rollback()
        log_call(conn, ctx, name, "error", started, args, "internal error")
        return _text_result(msg_id, {"error": "Internal error while running the tool."}, True)
    log_call(conn, ctx, name, "ok", started, args, payload.pop("_audit", "") if isinstance(payload, dict) else "")
    oauth.touch_grant(conn, ctx["grant_id"])
    return _text_result(msg_id, payload)
