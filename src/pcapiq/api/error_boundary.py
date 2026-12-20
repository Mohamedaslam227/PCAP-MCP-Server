"""The only layer that converts exceptions into MCP tool results.

Every tool returns the same JSON envelope: ``{"ok", "data", "error"}``.
Failures are additionally marked ``isError=true`` on the MCP result, so
clients and models can tell a failed call from a successful one.
"""

from collections.abc import Callable
from functools import wraps
import json
import logging
from typing import Any, ParamSpec
from uuid import uuid4

from mcp.types import CallToolResult, TextContent

from pcapiq.schemas.errors import ApplicationError

from .responses import error_response, internal_error_response, success_response

P = ParamSpec("P")
logger = logging.getLogger(__name__)


def failed_result(envelope: dict[str, Any]) -> CallToolResult:
    return CallToolResult(
        content=[TextContent(type="text", text=json.dumps(envelope))],
        structured_content=envelope,
        is_error=True,
    )


def tool_boundary(
    function: Callable[P, dict[str, Any]],
) -> Callable[P, dict[str, Any] | CallToolResult]:
    """Wrap a tool so it always returns the envelope and never raises."""

    @wraps(function)
    def wrapped(*args: P.args, **kwargs: P.kwargs) -> dict[str, Any] | CallToolResult:
        try:
            return success_response(function(*args, **kwargs))
        except ApplicationError as error:
            logger.info("Tool %s failed: %s", function.__name__, error.code)
            return failed_result(error_response(error))
        except Exception:
            error_id = uuid4().hex
            logger.exception(
                "Unexpected failure in tool %s; error_id=%s", function.__name__, error_id
            )
            return failed_result(internal_error_response(error_id))

    return wrapped
