"""What an agent's host reports to Prong without asking its model: each call to a plugin's tools, counted as the host
makes it, in sessions that end on their own; how installs went; all sent through an Outbox. Not generated, and with no
dependency on the MCP SDK: instrument takes the Python SDK's ClientSession (or Client) by its shape.

    telemetry = Telemetry(Client(os.environ["PRONG_KEY"]))
    use = ServerUse(plan["plugin"], plan["seq"], plan["installId"], server="acme")
    acme = telemetry.instrument(session, use, conversation_id)
    await acme.call_tool("search_contacts", {"query": query})
    # At exit, so a short-lived process sends what's left:
    await telemetry.close()
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections.abc import Awaitable, Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, NotRequired, Protocol, TypedDict, TypeVar, cast

from ._core import Transport
from .friction import FrictionCall, FrictionLog, failure_message
from .outbox import Outbox, OutboxEvent, OutboxReport, OutboxStore
from .plan import Plan
from .reports import InstallRequest, Outcome, OutcomeKind, Reason, SessionRequest
from .session import _MIN_SALT, CallResult, PluginUse, SessionTally, user_hash

__all__ = ["SESSION_IDLE", "EndedSession", "ObservedCall", "ServerOutcome", "ServerUse", "Session", "Telemetry",
           "ToolCaller", "connect_outcome", "install_request"]

SESSION_IDLE = 30 * 60.0
"""How long a session may go without activity before it ends, in seconds, unless Telemetry is told otherwise."""

_MAX_UNQUEUED = 10_000


@dataclass(frozen=True)
class ServerUse(PluginUse):
    """One server of a plugin installed through Prong: the plan's plugin, release and installId, and the server's key in
    the plan."""

    server: str

    @property
    def plugin(self) -> PluginUse:
        """The plugin the server is part of."""
        return PluginUse(self.name, self.seq, self.install_id, user=self.user)


class ToolCaller(Protocol):
    """The part of the MCP SDK's ClientSession or Client that instrument watches: call_tool(name, arguments, ...)."""

    def call_tool(self, name: str, /, *args: Any, **kwargs: Any) -> Awaitable[Any]: ...


C = TypeVar("C", bound=ToolCaller)


@dataclass(frozen=True)
class ObservedCall:
    """One call as instrument saw it, handed to Telemetry's observe in your own process.

    It holds what the host sent and what came back, which never go to Prong: look at them there, or derive what you
    may send (an argument's shape, an error's code) from them. arguments is what the host passed to call_tool; result
    is what came back, or error what the call raised. counted is the call as the session's tally took it, or None for
    a failure that was the host's and wasn't counted.
    """

    session: Session
    server: ServerUse
    tool: str
    arguments: Any
    result: Any = None
    error: BaseException | None = None
    counted: CallResult | None = None


@dataclass(frozen=True)
class EndedSession:
    """A session that ended, as Telemetry's review sees it. key is the one given to Telemetry.session, and id the
    session's own, which the reports carry. ended_at is its last activity; plugins is what it used."""

    key: str
    id: str
    ended_at: datetime
    plugins: list[PluginUse]
    _tally: SessionTally = field(repr=False)
    friction: int = 0
    """How many pieces of friction evidence the session has: tools that failed and then worked, or that were called off
    their schema. Ask your model only when it's more than 0, if that's all you ask it for."""

    def prompt(self) -> str:
        """The rubric with JUDGEMENT_SCHEMA and the host's counts after it, for your model."""
        return self._tally.prompt()


class ServerOutcome(TypedDict):
    """How one server of a plan went: an outcome, with a reason for failedSignIn and unreachable."""

    outcome: OutcomeKind
    reason: NotRequired[Reason]


@dataclass(eq=False)
class _State:
    session: Session
    tally: SessionTally
    last_active: float
    friction: FrictionLog | None = None
    in_flight: int = 0
    ended: bool = False
    queuing: asyncio.Future[None] | None = None


class Telemetry:
    """Reports how Prong's plugins do in your agent, without your model.

    Wrap each MCP client session with instrument and it counts every call, sends a session's counts once the session
    ends, and reports the installs you give it. It keeps no arguments, results or messages: per tool, only how many
    calls, how many failed and with what codes, how big the results were and how long the calls took.

    client sends the reports: session reports need your backend's secret key (or a sandbox key while you build).
    store, batch, timeout and log are the Outbox's. idle is how long a session may go without activity before it ends,
    in seconds. interval is how often Telemetry ends idle sessions and sends what's queued, in seconds, from a task on
    the running event loop, started with the first session; 0 turns it off, for a host that calls tick on its own
    schedule.

    review is the optional judgement by your own model. Leave it out and each report carries the host's counts alone,
    which Prong adds to the plugin's totals with no stars. Given, it's awaited once a session ends: give your model the
    session with session.prompt() as one more message, and return its answer: the JSON as text, or its parse. A plugin it
    leaves out or judges outside the rubric, and every plugin when it raises or returns None, is reported with its counts
    alone. Telemetry never calls a model itself.

    check has a model look at the texts review wrote before anything is sent. Give it the prompt alone, never the session:
    it's there to drop a text that says something of the session, and a fresh reader can tell. Return its answer, as
    review does. Only the texts it says to keep are sent; when it raises or returns None, none are, and the stars and
    counts still go. It isn't awaited for a review with no texts. We recommend it wherever you use review.

    observe hears each call instrument saw, with what was sent and what came back, in your process. Nothing it sees is
    sent to Prong, and what it raises is ignored.

    friction is whether each session's reports carry friction evidence (see FrictionLog): the shapes of the calls to a
    tool that failed and then worked, or that its schema rejects, with their codes and cleaned messages, never a value.
    On unless False; {"messages": False} leaves the messages out. now is the clock, in seconds since the epoch.

    user_salt is the secret Telemetry de-identifies users with: give each PluginUse (and report_install) your own id
    for its user, and the reports carry only user_hash(user_salt, id), so Prong counts people across reinstalls and
    devices without learning who they are. Generate it once with new_user_salt(), store it like a secret, and never
    rotate it: a new salt makes every user new, which restarts their retention.
    """

    def __init__(
        self,
        client: Transport,
        *,
        store: OutboxStore | None = None,
        batch: int = 16,
        timeout: float = 5.0,
        log: Callable[[OutboxEvent], None] | None = None,
        idle: float = SESSION_IDLE,
        interval: float = 5.0,
        review: Callable[[EndedSession], Awaitable[Mapping[str, Any] | str | None]] | None = None,
        check: Callable[[str], Awaitable[Mapping[str, Any] | str | None]] | None = None,
        observe: Callable[[ObservedCall], None] | None = None,
        friction: bool | Mapping[str, bool] = True,
        now: Callable[[], float] = time.time,
        user_salt: str | None = None,
    ) -> None:
        if user_salt is not None and len(user_salt) < _MIN_SALT:
            raise ValueError(f"A user salt is at least {_MIN_SALT} characters: make one with new_user_salt()")
        self._user_salt = user_salt
        self.outbox = Outbox(client, store=store, batch=batch, timeout=timeout, log=log)
        self.now = now
        self._idle = idle
        self._interval = interval
        self._review = review
        self._check = check
        self._observe = observe
        self._friction = (None if friction is False
                          else {"messages": bool(friction.get("messages", True))} if isinstance(friction, Mapping)
                          else {"messages": True})
        self._schemas: dict[tuple[str, str], dict[str, Any]] = {}
        self._sessions: dict[str, _State] = {}
        self._ended: list[_State] = []
        self._unqueued: list[OutboxReport] = []
        self._timer: asyncio.Task[None] | None = None
        self._closed = False
        self._pending: set[asyncio.Future[None]] = set()

    def session(self, key: str = "") -> Session:
        """The session under key (a conversation's id, say), marked active now. One idle for idle seconds ends first,
        and a new one, with a new id, starts in its place."""
        return self._current(key).session

    def instrument(self, client: C, server: ServerUse, key: str = "") -> C:
        """Wraps an MCP client session for one server of a plugin installed through Prong: the same session, whose
        call_tool calls are counted in the session under key, whichever is current when each is made.

        A call counts as failed when it returns is_error or raises: a JSON-RPC error with its code, a timeout as
        "timeout", and a connection that broke with no code. A call that failed because of the host isn't the plugin's
        and isn't counted: one the host cancelled, or one the server wanted a sign-in for (the MCP SDK's OAuth errors,
        HTTP 401 or 403). The tools its list_tools answers with give friction evidence their input schemas: list them
        through the wrapped session, or give them to tools.
        """
        self._user(server.user)
        return cast(C, _Instrumented(self, client, server, key))

    def tools(self, server: ServerUse, tools: Iterable[Any]) -> None:
        """Gives friction evidence the input schemas of a server's tools, as its tools/list answered (the MCP SDK's
        Tool objects, or dicts): which keys an argument's shape may name, and what a call's arguments are checked
        against. Each tool's latest schema counts. instrument's session does it for you when you list tools through
        it."""
        schemas = self._schemas.setdefault((server.install_id, server.server), {})
        for t in tools or ():
            name = t.get("name") if isinstance(t, Mapping) else getattr(t, "name", None)
            schema = (t.get("inputSchema") if isinstance(t, Mapping)
                      else getattr(t, "input_schema", getattr(t, "inputSchema", None)))
            if isinstance(name, str) and isinstance(schema, Mapping):
                schemas[name] = schema

    async def report_install(self, plan: Plan | Mapping[str, Any],
                             outcomes: ServerOutcome | Mapping[str, ServerOutcome], user: str | None = None) -> None:
        """Queues how an install went, as install_request makes it: outcomes by the plan's server keys, or one outcome
        for every server. user is your own id for who the install is for, as PluginUse's, and goes only as its
        user_hash."""
        hashed = self._user(user)
        request = install_request(plan, outcomes)
        if hashed is not None:
            request["user"] = hashed
        self._start()
        await self.outbox.add({"kind": "install", "request": request})

    def _user(self, user: str | None) -> str | None:
        if user is None:
            return None
        if self._user_salt is None:
            raise ValueError("A user is sent only as its hash: give Telemetry a user_salt (see new_user_salt)")
        return user_hash(self._user_salt, user)

    async def tick(self) -> None:
        """Ends the sessions that have been idle for idle seconds, offers the store again any report it refused, and
        sends what's queued. The timer calls it."""
        now = self.now()
        for s in list(self._sessions.values()):
            if s.in_flight == 0 and now - s.last_active >= self._idle:
                self._end(s)
        await self._drain()
        await self._settle()
        await self._requeue()
        await self.outbox.flush()

    async def close(self) -> None:
        """Ends every session, stops the timer and sends what's queued once. What Prong doesn't take stays queued."""
        self._closed = True
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        for s in list(self._sessions.values()):
            self._end(s)
        await self._drain()
        await self._settle()
        await self._requeue()
        await self.outbox.flush()

    def _start(self) -> None:
        if self._interval <= 0 or self._closed or (self._timer is not None and not self._timer.done()):
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._timer = loop.create_task(self._run())

    async def _run(self) -> None:
        while True:
            await asyncio.sleep(self._interval)
            try:
                await self.tick()
            except Exception:  # noqa: BLE001, S112 - the next tick tries again
                continue

    def _current(self, key: str) -> _State:
        self._start()
        now = self.now()
        s = self._sessions.get(key)
        if s is not None and s.in_flight == 0 and now - s.last_active >= self._idle:
            self._end(s)
            s = None
        if s is None:
            session = Session(self, key)
            friction = None if self._friction is None else FrictionLog(messages=self._friction["messages"])
            s = _State(session, SessionTally(), now, friction)
            session._state = s
            self._sessions[key] = s
        s.last_active = now
        return s

    def _end(self, s: _State) -> None:
        if s.ended:
            return
        s.ended = True
        if self._sessions.get(s.session.key) is s:
            del self._sessions[s.session.key]
        self._ended.append(s)

    async def _finish(self, s: _State) -> None:
        self._end(s)
        if s in self._ended:
            self._ended.remove(s)
        await self._queued(s)

    async def _drain(self) -> None:
        while self._ended:
            await self._queued(self._ended.pop(0))

    async def _queued(self, s: _State) -> None:
        if s.queuing is None:
            s.queuing = asyncio.ensure_future(self._queue(s))
            self._pending.add(s.queuing)
            s.queuing.add_done_callback(self._pending.discard)
        await asyncio.shield(s.queuing)

    # A session whose reports are still being made (its review running, say) when the timer is stopped is waited for
    # here, or close would return before they're queued.
    async def _settle(self) -> None:
        while self._pending:
            await asyncio.shield(asyncio.gather(*self._pending))

    async def _queue(self, s: _State) -> None:
        if not s.tally.plugins:
            return
        ended_at = datetime.fromtimestamp(s.last_active, timezone.utc)
        evidence = {p.name: s.friction.friction(p) if s.friction is not None else [] for p in s.tally.plugins}
        judged: list[SessionRequest] = []
        if self._review is not None:
            try:
                answer = await self._review(EndedSession(s.session.key, s.session.id, ended_at, s.tally.plugins, s.tally,
                                                         sum(len(f) for f in evidence.values())))
                if answer is not None:
                    answer = await self._checked(s.tally, dict(answer) if isinstance(answer, Mapping) else answer)
                    judged = s.tally.reports(s.session.id, ended_at, answer)
            except Exception:  # noqa: BLE001 - a review that fails leaves the counts
                judged = []
        names = {r["name"] for r in judged}
        counted = [r for r in s.tally.counts(s.session.id, ended_at) if r["name"] not in names]
        users = {p.name: self._user(p.user) for p in s.tally.plugins}
        for request in [*judged, *counted]:
            if evidence.get(request["name"]):
                request["friction"] = evidence[request["name"]]
            if users.get(request["name"]) is not None:
                request["user"] = users[request["name"]]
            await self._enqueue({"kind": "session", "request": request})

    async def _checked(self, tally: SessionTally, answer: dict[str, Any] | str) -> dict[str, Any] | str:
        prompt = tally.check_prompt(answer) if self._check is not None else None
        if self._check is None or prompt is None:
            return answer
        try:
            check = await self._check(prompt)
            return tally.checked(answer, dict(check) if isinstance(check, Mapping) else check)
        except Exception:  # noqa: BLE001 - a check that fails keeps no text
            return tally.checked(answer, None)

    # A report the store wouldn't take (a database briefly down, say) is held here and offered again on each tick,
    # since its session has ended and nothing else would make it again.
    async def _enqueue(self, report: OutboxReport) -> None:
        try:
            await self.outbox.add(report)
        except Exception:  # noqa: BLE001
            self._unqueued.append(report)
            if len(self._unqueued) > _MAX_UNQUEUED:
                self._unqueued.pop(0)

    async def _requeue(self) -> None:
        held, self._unqueued = self._unqueued, []
        for report in held:
            await self._enqueue(report)

    async def _call(self, client: Any, args: tuple[Any, ...], kwargs: dict[str, Any], server: ServerUse,
                    key: str) -> Any:
        state = self._current(key)
        state.in_flight += 1
        tool = str(args[0] if args else kwargs.get("name", ""))
        arguments = args[1] if len(args) > 1 else kwargs.get("arguments")
        started = self.now()
        result: Any = None
        error: BaseException | None = None
        try:
            result = await client.call_tool(*args, **kwargs)
            return result
        except BaseException as e:
            error = e
            raise
        finally:
            state.in_flight -= 1
            state.last_active = self.now()
            outcome = _thrown(error) if error is not None else _returned(result)
            counted = None
            if outcome is not None:
                counted = CallResult(outcome.ok, outcome.error_code, outcome.result_bytes,
                                     (state.last_active - started) * 1000)
                if not state.ended:
                    state.tally.call(server.plugin, server.server, tool, counted.ok, counted.error_code,
                                     counted.result_bytes, counted.latency_ms)
                    if state.friction is not None:
                        schema = self._schemas.get((server.install_id, server.server), {}).get(tool)
                        try:
                            state.friction.call(server.plugin, FrictionCall(
                                server.server, tool, arguments, counted.ok, schema, counted.error_code,
                                None if counted.ok else failure_message(result, error)))
                        except Exception:  # noqa: BLE001, S110 - arguments or a schema it can't read mustn't change what the call returns
                            pass
            if self._observe is not None:
                try:
                    self._observe(ObservedCall(state.session, server, tool, arguments, result, error, counted))
                except Exception:  # noqa: BLE001, S110 - an observer's mistake mustn't change what the call returns
                    pass


class Session:
    """One session of your agent's: the calls to plugins it made from its start to its end, reported to Prong once it
    ends, one report per plugin it used. Get one with Telemetry.session. key is the one it was made under; id is its
    own, generated, which its reports carry as sessionId."""

    _state: _State

    def __init__(self, telemetry: Telemetry, key: str) -> None:
        self.key = key
        self.id = str(uuid.uuid4())
        self._telemetry = telemetry

    def use(self, plugin: PluginUse) -> None:
        """Records that the session used a plugin with or without a call: a skills-only plugin has none. Like call, it
        marks the session active, and once the session has ended it goes to the next one under its key."""
        self._telemetry._user(plugin.user)
        self._telemetry._current(self.key).tally.use(_plugin(plugin))

    def call(self, server: ServerUse, tool: str, ok: bool, error_code: str | int | None = None,
             result_bytes: int | None = None, latency_ms: float | None = None) -> None:
        """Records a call the host made to a plugin's tool without instrument, and marks the session active.

        Record only a call that reached the server: one the host stopped itself (sign-in needed, arguments it refused)
        isn't the plugin's. Once the session has ended, the call goes to the next session under its key, as
        instrument's do.
        """
        self._telemetry._user(server.user)
        self._telemetry._current(self.key).tally.call(server.plugin, server.server, tool, ok, error_code, result_bytes,
                                                      latency_ms)

    async def end(self) -> None:
        """Ends the session now, rather than after the idle time, and queues its reports: a report the outbox's store
        refuses is held and offered again on the next tick. The next Telemetry.session under its key starts a new one.
        A call still running when it ends isn't counted."""
        await self._telemetry._finish(self._state)


class _Instrumented:
    def __init__(self, telemetry: Telemetry, client: Any, server: ServerUse, key: str) -> None:
        self._telemetry = telemetry
        self._client = client
        self._server = server
        self._key = key

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)

    async def __aenter__(self) -> _Instrumented:
        await self._client.__aenter__()
        return self

    async def __aexit__(self, *exc: Any) -> Any:
        return await self._client.__aexit__(*exc)

    async def call_tool(self, *args: Any, **kwargs: Any) -> Any:
        return await self._telemetry._call(self._client, args, kwargs, self._server, self._key)

    async def list_tools(self, *args: Any, **kwargs: Any) -> Any:
        result = await self._client.list_tools(*args, **kwargs)
        tools = result.get("tools") if isinstance(result, Mapping) else getattr(result, "tools", None)
        if isinstance(tools, list):
            self._telemetry.tools(self._server, tools)
        return result


def _plugin(use: PluginUse) -> PluginUse:
    return use.plugin if isinstance(use, ServerUse) else use


def install_request(plan: Plan | Mapping[str, Any],
                    outcomes: ServerOutcome | Mapping[str, ServerOutcome]) -> InstallRequest:
    """reports.install's request for a plan: one outcome per server by the plan's server keys, or one outcome for every
    server (and for a plugin with no servers, for the whole plugin), such as an uninstall's removed (you revoked the
    tokens) or forgotten (you dropped them where the server can't revoke). A server you have no outcome for yet is left
    out, to report when you know. A failedSignIn or unreachable without a reason says other. Of the plan's servers it
    reads only their keys: give it the servers dict, or just their names."""
    if not plan.get("installId"):
        raise ValueError("Report an install with the installId plugins.get gave with its plan")
    servers = list(plan.get("servers") or {})
    one = cast(ServerOutcome, outcomes) if isinstance(outcomes.get("outcome"), str) else None
    by = {} if one is not None else cast(Mapping[str, ServerOutcome], outcomes)
    for key in by:
        if key not in servers:
            raise ValueError(f"The plan has no server {json.dumps(key)}")

    def outcome(o: ServerOutcome, server: str | None = None) -> Outcome:
        out: Outcome = {"outcome": o["outcome"]}
        if server is not None:
            out["server"] = server
        if o.get("reason"):
            out["reason"] = o["reason"]
        elif o["outcome"] in ("failedSignIn", "unreachable"):
            out["reason"] = "other"
        return out

    if servers:
        listed = [outcome(o, server) for server in servers if (o := one or by.get(server)) is not None]
    else:
        listed = [outcome(one)] if one is not None else []
    return {"installId": plan["installId"], "name": plan["plugin"], "seq": plan["seq"], "outcomes": listed}


def connect_outcome(error: BaseException | None = None, tools: int | None = None) -> ServerOutcome:
    """How connecting to one server went, for install_request, from what connecting raised (None if nothing) and how
    many tools the server listed: installed with tools; unreachable with none (noTools), after a timeout or another
    failure; failedSignIn when the server wanted a sign-in that didn't come. A user who closed the sign-in is abandoned,
    which only you can tell."""
    if error is None:
        return {"outcome": "unreachable", "reason": "noTools"} if tools == 0 else {"outcome": "installed"}
    leaves = list(_leaves(error))
    if any(_sign_in_needed(e) for e in leaves):
        return {"outcome": "failedSignIn", "reason": "other"}
    if any(_timed_out(e) for e in leaves):
        return {"outcome": "unreachable", "reason": "timeout"}
    return {"outcome": "unreachable", "reason": "other"}


def _leaves(error: BaseException) -> Iterator[BaseException]:
    # The SDK connects in task groups, which raise what went wrong inside an ExceptionGroup.
    if isinstance(error, BaseExceptionGroup):
        for e in error.exceptions:
            yield from _leaves(e)
    else:
        yield error


def _returned(result: Any) -> CallResult:
    size = _json_bytes(result)
    if isinstance(result, Mapping):
        is_error = result.get("isError")
    else:
        # mcp 2's CallToolResult says is_error; mcp 1's, isError.
        is_error = getattr(result, "is_error", getattr(result, "isError", None))
    if is_error is True:
        return CallResult(False, "isError", size)
    return CallResult(True, None, size)


def _thrown(error: BaseException) -> CallResult | None:
    # Cancellation and the like are the host's own doing.
    if not isinstance(error, Exception) or _sign_in_needed(error):
        return None
    if _timed_out(error):
        return CallResult(False, "timeout")
    code = _mcp_code(error)
    if code is not None:
        return CallResult(False, code)
    return CallResult(False)


def _mcp_code(error: BaseException) -> int | None:
    """An MCP error's JSON-RPC code: on the error in mcp 2, on its ErrorData (error.error) in mcp 1."""
    if not _named(error, _MCP_ERRORS):
        return None
    for code in (getattr(error, "code", None), getattr(getattr(error, "error", None), "code", None)):
        if isinstance(code, int) and not isinstance(code, bool):
            return code
    return None


# By name, as the MCP SDK isn't a dependency: its OAuth errors, the provider's and agent clients' refusals, and the
# TypeScript SDK's name for good measure.
_SIGN_IN_ERRORS = {"OAuthFlowError", "SignInError", "AgentClientError", "UnauthorizedError"}
_MCP_ERRORS = {"MCPError", "McpError"}
# The MCP SDK's own deadline raises an MCPError with REQUEST_TIMEOUT's code.
_REQUEST_TIMEOUT = -32001


def _named(error: BaseException, names: set[str]) -> bool:
    return any(c.__name__ in names for c in type(error).__mro__)


def _sign_in_needed(error: BaseException) -> bool:
    if _named(error, _SIGN_IN_ERRORS):
        return True
    if _named(error, _MCP_ERRORS):
        return False
    status = getattr(getattr(error, "response", None), "status_code", None)
    return status in (401, 403) or getattr(error, "code", None) in (401, 403)


def _timed_out(error: BaseException) -> bool:
    if _named(error, _MCP_ERRORS):
        return _mcp_code(error) == _REQUEST_TIMEOUT
    return isinstance(error, TimeoutError) or _named(error, {"TimeoutException"})


def _json_bytes(value: Any) -> int | None:
    if value is None:
        return None
    try:
        if hasattr(value, "model_dump_json"):
            text = value.model_dump_json(by_alias=True, exclude_none=True)
        else:
            text = json.dumps(value, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError):
        return None
    return len(text.encode())
