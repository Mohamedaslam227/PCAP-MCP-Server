import unittest

from mcp.types import CallToolResult

from pcapiq.api.error_boundary import tool_boundary
from pcapiq.schemas.errors import ValidationError


class ToolBoundaryTests(unittest.TestCase):
    def test_wraps_success(self) -> None:
        @tool_boundary
        def example() -> dict[str, int]:
            return {"value": 7}

        self.assertEqual(example(), {"ok": True, "data": {"value": 7}, "error": None})

    def test_expected_error_is_flagged_as_mcp_error(self) -> None:
        @tool_boundary
        def example() -> dict[str, int]:
            raise ValidationError("bad input", details={"field": "limit"})

        result = example()
        self.assertIsInstance(result, CallToolResult)
        self.assertTrue(result.is_error)
        self.assertFalse(result.structured_content["ok"])
        self.assertEqual(
            result.structured_content["error"],
            {
                "code": "VALIDATION_ERROR",
                "message": "bad input",
                "details": {"field": "limit"},
                "retryable": False,
            },
        )

    def test_unexpected_error_hides_internals(self) -> None:
        @tool_boundary
        def example() -> dict[str, int]:
            raise RuntimeError("sensitive internal information")

        with self.assertLogs("pcapiq.api.error_boundary", level="ERROR"):
            result = example()
        self.assertTrue(result.is_error)
        error = result.structured_content["error"]
        self.assertEqual(error["code"], "INTERNAL_ERROR")
        self.assertNotIn("sensitive", result.content[0].text)
        self.assertTrue(error["details"]["error_id"])


if __name__ == "__main__":
    unittest.main()
