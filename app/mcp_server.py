import asyncio
from typing import Any, Literal
from mcp.server.fastmcp import FastMCP
from pydantic import BaseModel, Field
from app.splunk import login_events, ip_events

mcp = FastMCP('siem-readonly-tools')


class EventResult(BaseModel):
    events: list[dict[str, Any]] = Field(max_length=200)
    limit: Literal[200] = 200


@mcp.tool()
async def get_user_logins(user: str, start: int, end: int) -> EventResult:
    """Retrieve up to 200 authentication events for one user in a bounded UTC epoch window."""
    return EventResult(events=await asyncio.to_thread(login_events, user, start, end))


@mcp.tool()
async def get_ip_activity(src_ip: str, start: int, end: int) -> EventResult:
    """Retrieve up to 200 authentication events for one IP in a bounded UTC epoch window."""
    return EventResult(events=await asyncio.to_thread(ip_events, src_ip, start, end))


if __name__ == '__main__':
    mcp.run(transport='stdio')
