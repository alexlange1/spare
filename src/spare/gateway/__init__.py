"""Spare gateway: the owner-run renter API, MCP server, miner hub, ledger writer and buyback executor.

Entry points: :func:`spare.gateway.app.create_app` (the FastAPI app) and ``spare-gateway``
(:mod:`spare.gateway.main`). Modules:

* ``app`` wiring and lifespan; ``context`` the wired services; ``main`` the CLI
* ``db`` SQLite schema and upserts; ``auth`` accounts and API keys; ``billing`` balances and reservations
* ``rails`` payment rails (fake, gamma, card); ``registry`` phones and admission; ``hub`` miner host sockets
* ``leases`` the lease service; ``stream`` live screen; ``mcp_server`` MCP tools; ``api`` renter REST routes
* ``ledger_writer`` period files and commitments; ``buyback`` card-revenue burns; ``ledger_api`` public ledger
* ``relay`` validator fallback; ``stats`` network stats; ``trust`` the owner trust statement
"""
