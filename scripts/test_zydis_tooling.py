#!/usr/bin/env python3
"""Dependency-free regression tests for the opt-in Zydis tooling."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS = pathlib.Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
sys.path.insert(0, str(SCRIPTS))

import check_zydis_rules as rules  # noqa: E402
import export_zydis_rules as exporter_mod  # noqa: E402
import gen_zydis_length_tables as tables  # noqa: E402


def minimal_rules() -> list[dict]:
    header = {"kind": "header", "schema_version": 1}
    def_a = {
        "kind": "definition", "schema_version": 1, "encoding_family": "LEGACY",
        "index": 1, "mnemonic": "NOP", "isa": {"class": "GENERAL"},
        "operand_reference": 0, "operand_count": 1,
    }
    def_b = {
        "kind": "definition", "schema_version": 1, "encoding_family": "LEGACY",
        "index": 2, "mnemonic": "XCHG", "isa": {"class": "SSE"},
        "operand_reference": 1, "operand_count": 1,
    }
    operand = {"kind": "operand", "schema_version": 1, "index": 0,
               "encoding": "REG", "implicit": None}
    operand_b = {"kind": "operand", "schema_version": 1, "index": 1,
                 "encoding": "MEM", "implicit": None}
    layout = {"has_modrm": False, "flags": 0, "displacement_sizes": [],
              "immediate_sizes": []}
    path_a = {"kind": "path", "schema_version": 1, "schema_version_source": 1,
              "path_id": "a", "profile": "legacy32", "selectors": [
                  {"node": "OPCODE", "index": 144}],
              "layout": layout, "encoding_info_class": "LEGACY",
              "definition_ref": {"encoding_family": "LEGACY",
                                 "family_local_index": 1}}
    path_b = copy.deepcopy(path_a)
    path_b["path_id"] = "b"
    path_b["selectors"] = [{"node": "OPCODE", "index": 145}]
    path_b["definition_ref"]["family_local_index"] = 2
    return [header, def_a, def_b, operand, path_a, path_b, operand_b]


class ManifestTests(unittest.TestCase):
    INPUTS = ("src/Generated/DecoderTables.inc",
              "src/Generated/InstructionDefinitions.inc",
              "src/Generated/InstructionEncodings.inc")

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="lendiza-tooling-"))
        self.root = self.tmp / "zydis"
        self.inputs = []
        for rel in self.INPUTS:
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"fixture " + rel.encode())
            self.inputs.append({"path": rel,
                                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                                "size": path.stat().st_size})
        self.manifest = {
            "schema_version": 1,
            "revisions": {"zydis": tables.ZYDIS_COMMIT, "zycore": tables.ZYCORE_COMMIT},
            "profiles": {
                "legacy32": {"machine_mode": "ZYDIS_MACHINE_MODE_LEGACY_32",
                             "stack_width": "ZYDIS_STACK_WIDTH_32"},
                "long64": {"machine_mode": "ZYDIS_MACHINE_MODE_LONG_64",
                           "stack_width": "ZYDIS_STACK_WIDTH_64"},
            },
            "inputs": self.inputs,
            "generator_inputs": list(self.INPUTS),
        }

    def tearDown(self):
        for path in self.tmp.rglob("*"):
            try:
                os.chmod(path, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
            except OSError:
                pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_manifest_missing_revision_and_profiles(self):
        with self.assertRaisesRegex(tables.GenError, "missing reference manifest"):
            tables.load_manifest(self.tmp / "absent.json")
        manifest_file = self.tmp / "manifest.json"
        manifest_file.write_text(json.dumps(self.manifest), encoding="utf-8")
        tables.load_manifest(manifest_file)
        for mutate, message in (
            (lambda m: m["revisions"].update(zydis="0" * 40), "Zydis revision"),
            (lambda m: m["revisions"].update(zycore="0" * 40), "Zycore revision"),
            (lambda m: m["profiles"]["long64"].update(stack_width="32"), "profiles"),
            (lambda m: m.update(schema_version=2), "schema version"),
        ):
            changed = copy.deepcopy(self.manifest)
            mutate(changed)
            manifest_file.write_text(json.dumps(changed), encoding="utf-8")
            with self.assertRaises(tables.GenError, msg=message) as ctx:
                tables.load_manifest(manifest_file)
            self.assertIn(message, str(ctx.exception))

    def test_inputs_present_then_missing_or_modified(self):
        tables.verify_inputs(self.root, self.manifest)
        missing = self.root / self.INPUTS[0]
        saved = missing.read_bytes()
        missing.unlink()
        with self.assertRaisesRegex(tables.GenError, "missing reference input"):
            tables.verify_inputs(self.root, self.manifest)
        missing.write_bytes(saved)
        modified = self.root / self.INPUTS[1]
        modified.write_bytes(b"different")
        with self.assertRaisesRegex(tables.GenError, "modified reference input"):
            tables.verify_inputs(self.root, self.manifest)

    def test_git_revision_drift_is_rejected(self):
        if shutil.which("git") is None:
            self.skipTest("git is not installed")
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        subprocess.run(["git", "-C", str(self.root), "config", "user.email", "t@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(self.root), "config", "user.name", "test"], check=True)
        subprocess.run(["git", "-C", str(self.root), "add", "."], check=True)
        subprocess.run(["git", "-C", str(self.root), "commit", "-q", "-m", "fixture"], check=True)
        with self.assertRaisesRegex(tables.GenError, "revision drift"):
            tables.verify_inputs(self.root, self.manifest)


class GeneratorIO(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="lendiza-genio-"))
        self.path = self.tmp / "lendiza_zydis_tables.hpp"
        self.data = b"generated\ndata\n"

    def tearDown(self):
        for path in self.tmp.rglob("*"):
            try:
                os.chmod(path, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
            except OSError:
                pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_check_reports_missing_stale_obsolete_without_modifying(self):
        self.assertIn("missing", tables.check_output(self.path, self.data))
        self.path.write_bytes(b"old")
        os.chmod(self.path, stat.S_IREAD)
        self.assertIn("stale", tables.check_output(self.path, self.data))
        self.assertEqual(self.path.read_bytes(), b"old")
        os.chmod(self.path, stat.S_IWRITE | stat.S_IREAD)
        self.path.write_bytes(self.data)
        self.assertIsNone(tables.check_output(self.path, self.data))
        self.assertEqual(self.path.read_bytes(), self.data)
        obsolete = self.tmp / "lendiza_zydis_old_tables.hpp"
        obsolete.write_bytes(b"old")
        self.assertIn(obsolete.name, tables.check_output(self.path, self.data))
        self.assertEqual(obsolete.read_bytes(), b"old")

    def test_atomic_write_and_failed_publication_recovery(self):
        tables.write_atomic(self.path, b"original")
        with mock.patch.object(tables.os, "replace", side_effect=OSError("injected")):
            with self.assertRaises(OSError):
                tables.write_atomic(self.path, self.data)
        self.assertEqual(self.path.read_bytes(), b"original")
        self.assertEqual(list(self.tmp.glob("*.tmp")), [])
        tables.write_atomic(self.path, self.data)
        self.assertEqual(self.path.read_bytes(), self.data)
        self.assertEqual(list(self.tmp.glob("*.tmp")), [])
        other = self.tmp / "second"
        other.mkdir()
        tables.write_atomic(other / self.path.name, self.data)
        self.assertEqual((other / self.path.name).read_bytes(), self.path.read_bytes())

    @unittest.skipUnless(os.environ.get("LENDIZA_ZYDIS_ROOT"), "requires pinned checkout")
    def test_real_generator_is_byte_deterministic(self):
        manifest = tables.load_manifest(SCRIPTS / "zydis-manifest.json")
        first = tables.generate(pathlib.Path(os.environ["LENDIZA_ZYDIS_ROOT"]), manifest)
        second = tables.generate(pathlib.Path(os.environ["LENDIZA_ZYDIS_ROOT"]), manifest)
        self.assertEqual(first, second)
        expected = (ROOT / "include" / "lendiza_zydis_tables.hpp").read_text(encoding="utf-8")
        self.assertEqual(first, expected)


class OfflineRules(unittest.TestCase):
    def test_schema_selector_reference_and_conflict_diagnostics(self):
        defs, ops, paths = rules.validate(minimal_rules())
        self.assertEqual((len(defs), len(ops), len(paths)), (2, 2, 2))
        groups = rules.equal_length_groups(defs, paths)
        group = groups[0]
        by_mnemonic = {d["mnemonic"]: d for d in group["definitions"]}
        self.assertEqual(set(by_mnemonic), {"NOP", "XCHG"})
        # The offline consumer retains distinct ISA and operand metadata even
        # though both selector paths carry the same length layout.
        ops_by_index = {o["index"]: o for o in ops}
        self.assertEqual(by_mnemonic["NOP"]["isa"]["class"], "GENERAL")
        self.assertEqual(by_mnemonic["XCHG"]["isa"]["class"], "SSE")
        self.assertEqual(
            ops_by_index[by_mnemonic["NOP"]["operand_reference"]]["encoding"],
            "REG")
        self.assertEqual(
            ops_by_index[by_mnemonic["XCHG"]["operand_reference"]]["encoding"],
            "MEM")
        mutations = [
            (lambda r: r[0].update(schema_version=2), "schema version"),
            (lambda r: r.append({"kind": "mystery", "schema_version": 1}), "unsupported rule kind"),
            (lambda r: r[4]["selectors"][0].update(node="FUTURE"), "unknown selector"),
            (lambda r: r[4]["definition_ref"].update(family_local_index=99), "unresolved definition"),
            (lambda r: r.append(dict(r[4])), "conflicting path"),
            (lambda r: r[3].update(encoding="MODRM_REG }"), "malformed operand"),
            (lambda r: r[4].update(layout={"has_modrm": True, "flags": 0}), "conflicting ModR"),
        ]
        for mutate, message in mutations:
            records = copy.deepcopy(minimal_rules())
            if message == "conflicting path":
                records[-1] = dict(records[4])
                records[-1]["profile"] = "long64"
            else:
                mutate(records)
            with self.assertRaises(ValueError, msg=message) as ctx:
                rules.validate(records)
            self.assertIn(message, str(ctx.exception))


class ExporterTests(unittest.TestCase):
    def make_exporter(self, table, encodings=None, defs=None):
        manifest = {
            "schema_version": 1,
            "revisions": {"zydis": tables.ZYDIS_COMMIT, "zycore": tables.ZYCORE_COMMIT},
        }
        if encodings is None:
            encodings = [(0, [0, 0, 0], [0, 0, 0], [0, 0, 0])]
        if defs is None:
            defs = {"LEGACY": [1], "3DNOW": [1], "XOP": [1], "VEX": [1],
                    "EVEX": [1], "MVEX": [1]}
        return exporter_mod.Exporter(table, encodings, defs, manifest)

    def test_mode_split_and_compact_precedence(self):
        leaf = (0x80, 0)
        ex = self.make_exporter({"MODE": [[(0, 0), leaf, leaf]]})
        mode = exporter_mod.NODE_NAMES
        mode_node = next(k for k, v in mode.items() if v == "MODE")
        compact_node = next(k for k, v in mode.items() if v == "MODE_COMPACT")
        ex.walk("legacy32", (mode_node, 0), [], exporter_mod.FAMILY_LEGACY)
        ex.walk("long64", (mode_node, 0), [], exporter_mod.FAMILY_LEGACY)
        self.assertEqual(len(ex.paths), 2)
        by_profile = {p["profile"]: p for p in ex.paths}
        self.assertEqual(by_profile["legacy32"]["selectors"][0]["index"], 1)
        self.assertEqual(by_profile["long64"]["selectors"][0]["index"], 2)
        # MODE_COMPACT selects index 1 for legacy32 and index 0 for long64.
        encodings = [(0, [0, 0, 0], [0, 0, 0], [0, 0, 0]),
                     (2, [0, 0, 0], [0, 0, 0], [0, 0, 0])]
        ex2 = self.make_exporter(
            {"MODE_COMPACT": [[(0x80 | 1, 0), (0x80 | 0, 0)]]},
            encodings=encodings,
        )
        ex2.walk("legacy32", (compact_node, 0), [], exporter_mod.FAMILY_LEGACY)
        ex2.walk("long64", (compact_node, 0), [], exporter_mod.FAMILY_LEGACY)
        self.assertEqual(sorted((p["profile"], p["selectors"][0]["index"]) for p in ex2.paths),
                         [("legacy32", 1), ("long64", 0)])

    def test_vector_family_splits_and_trailing_opcode(self):
        leaf = (0x80, 0)
        table = {"XOP": [[leaf, leaf]],
                 "VEX": [[leaf, leaf]],
                 "EMVEX": [[leaf] * 34],
                 "OPCODE": [[leaf], [leaf], [leaf]]}
        for node, expected_families in (
            ("XOP", ["LEGACY", "XOP"]),
            ("VEX", ["LEGACY", "VEX"]),
            ("EMVEX", ["LEGACY"] + ["EVEX"] * 32 + ["MVEX"]),
            ("OPCODE", ["3DNOW"]),
        ):
            ex = self.make_exporter(table)
            value = 2 if node == "OPCODE" else 0
            node_type = next(k for k, v in exporter_mod.NODE_NAMES.items() if v == node)
            ex.walk("legacy32", (node_type, value), [], exporter_mod.FAMILY_LEGACY)
            got = [p["definition_ref"]["encoding_family"] for p in ex.paths]
            self.assertEqual(got, expected_families, node)

    def test_unknown_filter_and_conflicts_are_diagnostics(self):
        leaf = (0x80, 0)
        ex = self.make_exporter({})
        ex.walk("long64", (0x1F, 0), [], exporter_mod.FAMILY_LEGACY)
        self.assertIn(0x1F, ex.unknown_nodes)
        self.assertEqual(ex.paths, [])
        ex = self.make_exporter({}, defs={"LEGACY": [1]})
        ex.walk("long64", (0x80, 99), [], exporter_mod.FAMILY_LEGACY)
        self.assertTrue(any("unresolved definition reference" in x for x in ex.conflicts))
        self.assertEqual(ex.paths, [])
        ex = self.make_exporter({}, defs={"LEGACY": [1]})
        ex.walk("long64", (0x81, 0), [], exporter_mod.FAMILY_LEGACY)
        self.assertTrue(any("unresolved encoding class" in x for x in ex.conflicts))
        ex = self.make_exporter({})
        ex.walk("long64", (0x80, 0), [], exporter_mod.FAMILY_LEGACY)
        ex.walk("long64", (0x80, 0), [], exporter_mod.FAMILY_LEGACY)
        self.assertEqual(len(ex.paths), 1)

    def test_unknown_selector_does_not_silently_emit_leaf(self):
        ex = self.make_exporter({}, encodings=[(0, [0, 0, 0], [0, 0, 0], [0, 0, 0])])
        ex.tables["XOP"] = [[(0x1E, 0), (0x80, 0)]]
        xop_node = next(k for k, v in exporter_mod.NODE_NAMES.items() if v == "XOP")
        ex.walk("long64", (xop_node, 0), [], exporter_mod.FAMILY_LEGACY)
        self.assertIn(0x1E, ex.unknown_nodes)


class PublishedTooling(unittest.TestCase):
    RULES = ROOT / "build" / "zydis-export" / "zydis-rules-v1.jsonl"
    WITNESSES = ROOT / "build" / "zydis-export" / "zydis-witnesses-v1.json"
    ORACLE = ROOT / "build" / "zydis-export" / "zydis_oracle.exe"
    LENDIZA = ROOT / "build" / "zydis-export" / "lendiza_length_cli.exe"

    def need(self, *paths: pathlib.Path):
        if not all(path.exists() for path in paths):
            self.skipTest("run the local Zydis export first")

    def test_fixed_oracle_examples(self):
        self.need(self.ORACLE)
        examples = [json.loads(line) for line in
                    (ROOT / "tools" / "zydis_fixed_examples.jsonl").read_text(encoding="utf-8").splitlines()
                    if line.strip()]
        feed = "".join(("x" if item["profile"] == "long64" else "3")
                       + " " + item["bytes"] + "\n" for item in examples)
        out = subprocess.run([str(self.ORACLE)], input=feed, text=True,
                             capture_output=True, check=True).stdout.splitlines()
        self.assertEqual(out, [item["expected"] for item in examples])

    def test_dropped_path_and_mutated_selector_fail_reconciliation(self):
        self.need(self.RULES, self.WITNESSES, self.ORACLE, self.LENDIZA)
        bundle = json.loads(self.WITNESSES.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory(prefix="lendiza-audit-") as tmp:
            dropped = copy.deepcopy(bundle)
            dropped["witnesses"] = dropped["witnesses"][1:]
            dropped_file = pathlib.Path(tmp) / "dropped.json"
            dropped_file.write_text(json.dumps(dropped), encoding="utf-8")
            proc = subprocess.run([
                sys.executable, str(SCRIPTS / "audit_zydis_coverage.py"),
                "--rules", str(self.RULES), "--witnesses", str(dropped_file),
                "--oracle", str(self.ORACLE), "--lendiza", str(self.LENDIZA),
            ], text=True, capture_output=True)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertIn("dropped without witness or exclusion", proc.stdout + proc.stderr)
            mutated = copy.deepcopy(bundle)
            item = next(w for w in mutated["witnesses"] if w["bytes"])
            item["bytes"] = "00" + item["bytes"][2:] if item["bytes"].startswith("90") else "90"
            mutated_file = pathlib.Path(tmp) / "mutated.json"
            mutated_file.write_text(json.dumps(mutated), encoding="utf-8")
            proc = subprocess.run([
                sys.executable, str(SCRIPTS / "audit_zydis_coverage.py"),
                "--rules", str(self.RULES), "--witnesses", str(mutated_file),
                "--oracle", str(self.ORACLE), "--lendiza", str(self.LENDIZA),
            ], text=True, capture_output=True)
            self.assertEqual(proc.returncode, 1, proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
