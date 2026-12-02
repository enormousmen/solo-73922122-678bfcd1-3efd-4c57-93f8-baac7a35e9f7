"""Run the target site as three uvicorn servers in one process.

Listeners:
  * canonical      : WEB_CANONICAL_PORT (default 8443) — switchable chain
  * current-ref    : WEB_CURRENT_PORT   (default 8445) — fixed current chain
  * candidate-ref  : WEB_CANDIDATE_PORT (default 8444) — fixed candidate chain

Each server gets its own ``uvicorn.Config`` but shares the same FastAPI app
and the :class:`ChainManager`; the canonical server uses the manager's mutable
context through ``ssl_context_factory`` (required by uvicorn >= 0.50).

A single signal handler flips ``should_exit`` on every server so ``docker
stop`` / SIGTERM shuts all three listeners down cleanly.
"""

from __future__ import annotations

import asyncio
import logging
import os
import signal
from typing import List, Tuple

import uvicorn

from .app import create_app
from .chain_manager import ChainManager


def _port(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def build_servers() -> Tuple[ChainManager, List[Tuple[str, uvicorn.Server, int]]]:
    pki_dir = os.getenv("PKI_DIR", "/pki")
    host = os.getenv("WEB_HOST", "0.0.0.0")
    canonical_port = _port("WEB_CANONICAL_PORT", 8443)
    current_port = _port("WEB_CURRENT_PORT", 8445)
    candidate_port = _port("WEB_CANDIDATE_PORT", 8444)
    log_level = os.getenv("WEB_LOG_LEVEL", "info")

    manager = ChainManager(pki_dir)
    app = create_app(manager)

    # (role, port, ssl context)
    listener_specs = [
        ("canonical", canonical_port, manager.canonical_ctx),
        ("current-ref", current_port, manager.ref_contexts["current"]),
        ("candidate-ref", candidate_port, manager.ref_contexts["candidate"]),
    ]

    servers: List[Tuple[str, uvicorn.Server, int]] = []
    for role, port, ctx in listener_specs:
        config = uvicorn.Config(
            app,
            host=host,
            port=port,
            ssl_context_factory=lambda _config, _default, ctx=ctx: ctx,
            log_level=log_level,
            access_log=True,
            server_header=True,
        )
        server = uvicorn.Server(config)
        # We install our own process-wide signal handler below; prevent each
        # uvicorn Server from overwriting it with a handler for only itself.
        server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        servers.append((role, server, port))

    return manager, servers


async def amain() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    manager, servers = build_servers()
    ports = {role: port for role, _server, port in servers}
    logging.getLogger("web.server").info(
        "Target site starting: active=%s listeners=%s pki=%s",
        manager.active,
        ports,
        manager.pki_dir,
    )

    loop = asyncio.get_running_loop()

    def _request_shutdown(*_args: object) -> None:
        for _role, server, _port in servers:
            server.should_exit = True

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, _request_shutdown)
        except NotImplementedError:  # pragma: no cover - Windows fallback
            signal.signal(sig, lambda *_: _request_shutdown())

    await asyncio.gather(*(server.serve() for _role, server, _port in servers))
    logging.getLogger("web.server").info("All listeners stopped.")


def main() -> None:
    asyncio.run(amain())


if __name__ == "__main__":
    main()
