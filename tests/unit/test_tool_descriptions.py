import inspect
import unittest

from pcapiq.api.error_boundary import tool_boundary
from pcapiq.api.tools.registry import TOOL_FUNCTIONS, TOOL_SPECS


class ToolDescriptionTests(unittest.TestCase):
    def test_every_registered_tool_has_a_detailed_description(self) -> None:
        self.assertEqual(len(TOOL_FUNCTIONS), len(TOOL_SPECS))
        for function in TOOL_FUNCTIONS:
            with self.subTest(tool=function.__name__):
                description = inspect.getdoc(function)
                self.assertIsNotNone(description)
                self.assertGreater(len(description or ""), 150)
                self.assertIn("Returns:", description or "")

    def test_error_boundary_preserves_mcp_metadata(self) -> None:
        for function in TOOL_FUNCTIONS:
            with self.subTest(tool=function.__name__):
                wrapped = tool_boundary(function)
                self.assertEqual(wrapped.__name__, function.__name__)
                self.assertEqual(inspect.getdoc(wrapped), inspect.getdoc(function))
                self.assertEqual(inspect.signature(wrapped), inspect.signature(function))


if __name__ == "__main__":
    unittest.main()
