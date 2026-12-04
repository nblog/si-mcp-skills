# /// script
# requires-python = ">=3.13,<3.14"
# dependencies = []
# ///

"""Contract checks for the portable plugin package and its bundled MCP declaration.

Locks the Agent Plugins 1.0.0 layout adopted in ADR 0004: a root plugin.json with
the portable schema and the OpenAI overlay under extensions.com.openai, a root
mcp.json whose only server starts simcp.exe by bare name, no compatibility
.codex-plugin overlay, no bundled broker binary, and a marketplace entry that
resolves to the package. The checks mirror the closed schemas without fetching
them so the suite stays offline.
"""

import json
import unittest
from pathlib import Path
from re import fullmatch

ROOT = Path(__file__).resolve().parents[2]
PLUGIN = ROOT / "plugins" / "si-mcp-skills"
MARKETPLACE = ROOT / ".agents" / "plugins" / "marketplace.json"
MANIFEST_SCHEMA = "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json"
MCP_SCHEMA = "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json"
PORTABLE_MANIFEST_FIELDS = {
    "$schema", "name", "version", "description", "author", "homepage",
    "repository", "license", "keywords", "extensions",
}
AUTHOR_FIELDS = {"name", "email", "url"}
NAME_PATTERN = r"(?!.*(?:--|\.\.))[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?"
STDIO_SERVER_FIELDS = {"type", "command", "args", "env", "cwd"}
INTERFACE_FIELDS = (
    "displayName", "shortDescription", "longDescription",
    "developerName", "category", "defaultPrompt",
)


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


class PluginManifestContractTests(unittest.TestCase):
    def test_portable_manifest_without_compatibility_overlay(self):
        manifest = load(PLUGIN / "plugin.json")
        self.assertEqual(manifest["$schema"], MANIFEST_SCHEMA)
        self.assertEqual(manifest["name"], PLUGIN.name)
        self.assertTrue(1 <= len(manifest["name"]) <= 64)
        self.assertIsNotNone(fullmatch(NAME_PATTERN, manifest["name"]))
        self.assertLessEqual(set(manifest), PORTABLE_MANIFEST_FIELDS)
        self.assertLessEqual(set(manifest["author"]), AUTHOR_FIELDS)
        self.assertIsInstance(manifest["keywords"], list)
        self.assertTrue(all(isinstance(word, str) for word in manifest["keywords"]))
        self.assertFalse((PLUGIN / ".codex-plugin").exists())

    def test_openai_overlay_carries_the_presentation_fields(self):
        interface = load(PLUGIN / "plugin.json")["extensions"]["com.openai"]["interface"]
        for field in INTERFACE_FIELDS:
            self.assertIn(field, interface)
        prompts = interface["defaultPrompt"]
        self.assertIsInstance(prompts, list)
        self.assertTrue(1 <= len(prompts) <= 3)
        self.assertTrue(all(isinstance(prompt, str) and 0 < len(prompt) <= 128
                            for prompt in prompts))

    def test_mcp_declaration_resolves_simcp_by_name(self):
        config = load(PLUGIN / "mcp.json")
        self.assertEqual(set(config), {"$schema", "mcpServers"})
        self.assertEqual(config["$schema"], MCP_SCHEMA)
        self.assertEqual(set(config["mcpServers"]), {"systeminformer"})
        server = config["mcpServers"]["systeminformer"]
        self.assertLessEqual(set(server), STDIO_SERVER_FIELDS)
        self.assertEqual(server["type"], "stdio")
        self.assertEqual(server["command"], "simcp.exe")
        for forbidden in ("\\", "/", "$", ":"):
            self.assertNotIn(forbidden, server["command"])
        self.assertEqual(server["cwd"], "./")
        self.assertEqual(list(PLUGIN.rglob("simcp.exe")), [])

    def test_marketplace_entry_resolves_to_the_package(self):
        manifest = load(PLUGIN / "plugin.json")
        marketplace = load(MARKETPLACE)
        entries = [entry for entry in marketplace["plugins"] if entry["name"] == manifest["name"]]
        self.assertEqual(len(entries), 1)
        source = entries[0]["source"]
        self.assertEqual(source["source"], "local")
        self.assertEqual((MARKETPLACE.parent.parent.parent / source["path"]).resolve(),
                         PLUGIN.resolve())
        self.assertEqual(entries[0]["policy"],
                         {"installation": "AVAILABLE", "authentication": "ON_INSTALL"})

    def test_skills_are_discoverable_from_the_fixed_location(self):
        skills = PLUGIN / "skills"
        discovered = sorted(child.name for child in skills.iterdir()
                            if (child / "SKILL.md").is_file())
        self.assertEqual(discovered, ["hook-detect"])
        nested = [path for path in skills.rglob("SKILL.md")
                  if path.parent.parent != skills]
        self.assertEqual(nested, [])


if __name__ == "__main__":
    unittest.main()
