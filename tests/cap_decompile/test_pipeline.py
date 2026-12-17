import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from src import pipeline
from src.cli import parseArguments
from src.pysoot_adapter import metadataFromCap
from src.soot_ir import SymbolTable
from tests.cap_decompile.library_fixture import entriesFor, libraryComponents, writeZip


class PipelineTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path_ = Path(directory.name) / "library.cap"

    def test_library_has_two_methods_and_no_applet_metadata(self):
        writeZip(self.path_, entriesFor(libraryComponents()))
        package = pipeline.loadCap(self.path_)
        symbols = SymbolTable.fromDict({"package_aid": "f001020304", "package_version": [1, 0]})
        stages = pipeline.buildProgramStages(package, symbols)
        self.assertEqual(len(stages.program.methods), 2)
        self.assertEqual(metadataFromCap(package, symbols).applets, ())

    def test_present_empty_applet_component_is_rejected(self):
        components = libraryComponents()
        components["Applet.cap"] = b""
        writeZip(self.path_, entriesFor(components))
        with self.assertRaises(ValueError):
            pipeline.loadCap(self.path_)

    def test_missing_applet_is_rejected_if_header_declares_one(self):
        components = libraryComponents()
        header = bytearray(components["Header.cap"])
        header[9] |= 0x04
        components["Header.cap"] = bytes(header)
        writeZip(self.path_, entriesFor(components))
        with self.assertRaisesRegex(ValueError, "Header applet flag"):
            pipeline.loadCap(self.path_)

    def test_directory_must_match_applet_size_and_count(self):
        for offset in (8, 34):
            with self.subTest(offset=offset):
                components = libraryComponents()
                directory = bytearray(components["Directory.cap"])
                directory[offset] = 1
                components["Directory.cap"] = bytes(directory)
                writeZip(self.path_, entriesFor(components))
                with self.assertRaisesRegex(ValueError, "Directory disagrees"):
                    pipeline.loadCap(self.path_)

    def test_default_inputs_build_one_graph_per_method(self):
        arguments = parseArguments([])
        package = pipeline.loadCap(arguments.cap)
        symbols = pipeline.loadSymbols(arguments.symbols)
        with (
            patch("src.pipeline.buildCfg", wraps=pipeline.buildCfg) as build_graph,
            patch(
                "src.verification_engine.verifier.buildCfg",
                side_effect=AssertionError("Duplicate graph"),
            ),
        ):
            stages = pipeline.buildProgramStages(package, symbols)
        self.assertEqual(len(stages.methods), 7)
        self.assertEqual(build_graph.call_count, len(stages.methods))
        self.assertEqual(len(stages.graphs), len(stages.methods))
