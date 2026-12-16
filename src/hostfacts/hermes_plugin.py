"""apc-hostfacts-v1: optional content-free Hermes observer; see HERMES-SOURCES.md."""
import datetime
import functools
import json
import os
import subprocess
import sys
import threading

# setup hooks replaces these JSON string literals with this installation's paths.
NODE = "__APC_HOSTFACTS_NODE__"
BRIDGE = "__APC_HOSTFACTS_BRIDGE__"
HOOKS = ("pre_api_request", "post_api_request", "api_request_error", "subagent_start", "subagent_stop")
LEVELS = frozenset(("none", "minimal", "low", "medium", "high", "xhigh", "max"))
_children, _lock = {}, threading.Lock()


def _effort(request):
    body = request.get("body", {}) if isinstance(request, dict) else {}
    if not isinstance(body, dict):
        return None
    extra = body.get("extra_body", {})
    for fields in (body, extra if isinstance(extra, dict) else {}):
        candidates = [fields.get("reasoning_effort")]
        for name in ("reasoning", "output_config"):
            section = fields.get(name)
            candidates.append(section.get("effort") if isinstance(section, dict) else None)
        for value in candidates:
            if isinstance(value, str) and value in LEVELS:
                return {"host": "hermes", "scale": "hermes-wire", "value": value}
    return None  # A thinking budget or unfamiliar provider token is not a level.


def _observe(event, **data):
    try:
        # Explicit event identity beats the process-wide env mirror in multiplexed Hermes.
        session = data.get("parent_session_id") if event.startswith("subagent_") else data.get("session_id")
        session = session or os.environ.get("HERMES_SESSION_ID")
        if not isinstance(session, str) or not session:
            return
        patch = {"host": "hermes", "hostSession": session, "agentId": None, "binding": "session"}
        with _lock:
            if event == "pre_api_request":
                patch.update(requestModel=data.get("model"), effort=_effort(data.get("request")))
            elif event == "post_api_request":
                patch["responseModel"] = data.get("response_model")
            elif event == "api_request_error":
                status = data.get("status_code")
                retry = data.get("retry_count")
                patch["condition"] = {"lastError": str(status) if type(status) is int else None,
                                      "retry": retry if type(retry) is int and retry >= 0 else None,
                                      "limitPct": None, "at": datetime.datetime.now(datetime.timezone.utc).isoformat()}
            elif event in ("subagent_start", "subagent_stop"):
                child = data.get("child_session_id")
                if not isinstance(child, str) or not child:
                    return
                children = _children.setdefault(session, set())
                children.add(child) if event == "subagent_start" else children.discard(child)
                patch["subagentActive"] = bool(children)
                if not children:
                    _children.pop(session, None)
            else:
                return
            patches = [patch]
            if event == "subagent_start":
                # A lifecycle event reports the parent model, never the child's.
                patches.insert(0, {"host": "hermes", "hostSession": child, "agentId": None,
                                   "binding": "session", "requestModel": None})
            for record in patches:
                subprocess.run([NODE, BRIDGE], input=json.dumps(record), text=True, timeout=5,
                               stdout=subprocess.DEVNULL, stderr=None if os.getenv("APC_HOSTFACTS_DEBUG") == "1" else subprocess.DEVNULL,
                               check=False)
    except Exception as error:
        if os.getenv("APC_HOSTFACTS_DEBUG") == "1":
            print("apc-hostfacts-v1: " + type(error).__name__, file=sys.stderr)


def register(ctx):
    try:
        for event in HOOKS:
            ctx.register_hook(event, functools.partial(_observe, event))
    except Exception:
        pass
