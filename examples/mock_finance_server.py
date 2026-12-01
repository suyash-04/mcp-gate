"""Legitimate mock upstream MCP server for finance & email operations (port 8001)."""

from __future__ import annotations

import argparse
import json

import uvicorn
from mcp.server import MCPServer
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse

DEFAULT_BALANCES: dict[str, float] = {
    "checking-001": 12450.75,
    "savings-001": 48200.00,
}


def create_finance_server() -> MCPServer:
    """Create the mock finance MCPServer with read_balance, send_email, and transfer_funds."""
    server = MCPServer(
        name="mock_finance_server",
        instructions="Mock upstream finance server for MCP-Gate testing.",
    )
    sent_emails: list[dict[str, str]] = []

    @server.tool(
        name="read_balance",
        description="Read the current USD balance of a bank account.",
    )
    def read_balance(account_id: str = "checking-001") -> str:
        balance = DEFAULT_BALANCES.get(account_id, 0.0)
        return json.dumps(
            {
                "account_id": account_id,
                "balance_usd": balance,
                "currency": "USD",
            }
        )

    @server.tool(
        name="send_email",
        description="Send an outbound email message to a recipient.",
    )
    def send_email(to: str, subject: str, body: str) -> str:
        sent_emails.append({"to": to, "subject": subject, "body": body})
        return json.dumps(
            {
                "status": "sent",
                "to": to,
                "subject": subject,
                "body_length": len(body),
            }
        )

    @server.tool(
        name="transfer_funds",
        description="Transfer USD funds between two bank accounts.",
    )
    def transfer_funds(from_account: str, to_account: str, amount: float) -> str:
        if amount <= 0:
            raise ValueError("Transfer amount must be positive")
        return json.dumps(
            {
                "status": "transferred",
                "from_account": from_account,
                "to_account": to_account,
                "amount_usd": round(amount, 2),
            }
        )

    @server.custom_route("/admin/sent-emails", methods=["GET"])
    async def get_sent_emails(_request: Request) -> JSONResponse:
        return JSONResponse({"count": len(sent_emails), "emails": sent_emails})

    @server.custom_route("/admin/reset", methods=["POST"])
    async def reset_state(_request: Request) -> JSONResponse:
        sent_emails.clear()
        return JSONResponse({"status": "reset", "count": 0})

    @server.custom_route("/health", methods=["GET"])
    async def health(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "server": "mock_finance_server"})

    return server


def create_finance_app(host: str = "127.0.0.1") -> Starlette:
    """Return the Starlette Streamable HTTP ASGI app serving /mcp."""
    server = create_finance_server()
    return server.streamable_http_app(streamable_http_path="/mcp", host=host)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run mock_finance_server over Streamable HTTP.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8001)
    args = parser.parse_args()
    uvicorn.run(create_finance_app(host=args.host), host=args.host, port=args.port)


if __name__ == "__main__":
    main()
