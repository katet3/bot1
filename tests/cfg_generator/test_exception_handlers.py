import unittest
from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace

from src.cap_decompile.components.method_component import ExceptionHandlerInfo
from src.cap_decompile.model.method_info import OPCODES, parseBytecode
from src.cfg_generator.analysis.block_splitter import splitBasicBlocks
from src.cfg_generator.analysis.exception_edges import buildExceptionEdges
from src.cfg_generator.builder import buildCfg
from src.cfg_generator.model.edge import EdgeType
from src.jcvm_ir import VOID, Handler, MethodInput, Signature

CODES = {spec[0]: code for code, spec in OPCODES.items()}


def methodWith(handlers=(), body=None):
    if body is None:
        body = bytes(
            CODES[name]
            for name in (
                "nop",
                "aconst_null",
                "arraylength",
                "pop",
                "return",
                "pop",
                "return",
            )
        )
    return MethodInput(
        "0102030405/class_0/method_0",
        0,
        0,
        body,
        parseBytecode(body),
        1,
        0,
        0,
        handlers,
        Signature((), VOID),
        True,
    )


def exceptionalOffsets(cfg):
    starts = {block.id: block.start_offset for block in cfg.blocks}
    return [
        (starts[edge.source], starts[edge.target])
        for edge in cfg.edges
        if edge.edge_type == EdgeType.EXCEPTION
    ]


class ExceptionHandlerTests(unittest.TestCase):
    def test_typed_handler_splits_both_region_boundaries_and_target(self):
        cfg = buildCfg(methodWith((Handler(1, 4, 5, 0),)))
        self.assertEqual([block.start_offset for block in cfg.blocks], [0, 1, 4, 5])
        self.assertEqual(exceptionalOffsets(cfg), [(1, 5)])
        self.assertEqual(
            [block.start_offset for block in cfg.blocks if block.is_exception_handler], [5]
        )
        source, target = cfg.blocks[1], cfg.blocks[3]
        self.assertIn(target.id, source.successors)
        self.assertIn(source.id, target.predecessors)

        self.assertEqual(cfg.blocks[2].successors, [])

    def test_exclusive_end_may_equal_bytecode_length(self):
        method = methodWith((Handler(1, 7, 5, 0),))
        cfg = buildCfg(method)
        self.assertEqual([block.start_offset for block in cfg.blocks], [0, 1, 5])
        self.assertEqual(exceptionalOffsets(cfg), [(1, 5), (5, 5)])
        self.assertNotIn(len(method.bytecodes), cfg.offset_to_block)

    def test_nested_regions_and_shared_targets_keep_table_order_and_duplicates(self):
        body = methodWith().bytecodes + bytes([CODES["pop"], CODES["return"]])
        method = methodWith(
            (
                Handler(1, 4, 7, 3),
                Handler(2, 4, 5, 0, True),
                Handler(1, 4, 7, 0),
            ),
            body,
        )
        cfg = buildCfg(method)
        self.assertEqual(
            exceptionalOffsets(cfg),
            [
                (1, 7),
                (2, 7),
                (2, 5),
                (1, 7),
                (2, 7),
            ],
        )
        self.assertEqual(cfg.blocks[cfg.offset_to_block[7]].predecessors, [1, 2, 1, 2])

    def test_explicit_legacy_mapping_is_still_supported_at_cfg_boundary(self):
        typed = buildCfg(methodWith((Handler(1, 4, 5, 0),)))
        legacy = buildCfg(methodWith(({"start_pc": 1, "end_pc": 4, "handler_pc": 5},)))
        self.assertEqual(legacy, typed)

    def test_empty_or_absent_table_leaves_normal_cfg_unchanged(self):
        baseline = buildCfg(methodWith())
        for handlers in ((), [], None):
            with self.subTest(handlers=handlers):
                self.assertEqual(buildCfg(methodWith(handlers)), baseline)
        without_table = SimpleNamespace(token=0, instructions=methodWith().instructions)
        self.assertEqual(buildCfg(without_table), baseline)

    def test_invalid_ranges_and_instruction_boundaries_are_rejected(self):
        body = bytes(
            [
                CODES["nop"],
                CODES["bspush"],
                7,
                CODES["pop"],
                CODES["return"],
                CODES["pop"],
                CODES["return"],
            ]
        )
        cases = (
            Handler(2, 4, 5, 0),
            Handler(1, 2, 5, 0),
            Handler(1, 4, 2, 0),
            Handler(-1, 4, 5, 0),
            Handler(1, 8, 5, 0),
            Handler(1, 4, 7, 0),
            Handler(1, 4, -1, 0),
            Handler(4, 1, 5, 0),
            Handler(1, 1, 5, 0),
        )
        for handler in cases:
            with (
                self.subTest(handler=handler),
                self.assertRaisesRegex(ValueError, "Exception handler 0"),
            ):
                buildCfg(methodWith((handler,), body))

    def test_coordinates_must_be_integers_not_bools_or_coerced_values(self):
        for field in ("start", "end", "target"):
            for value in (True, "1", 1.0, None):
                with self.subTest(field=field, value=value):
                    handler = replace(Handler(1, 4, 5, 0), **{field: value})
                    with self.assertRaisesRegex(ValueError, "Exception handler 0"):
                        buildCfg(methodWith((handler,)))

    def test_raw_cap_coordinates_are_not_guessed(self):
        raw = ExceptionHandlerInfo(12, 0, 3, 16, 0)
        with self.assertRaisesRegex(ValueError, "method-local"):
            buildCfg(methodWith((raw,)))

    def test_incomplete_legacy_mapping_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Exception handler 0"):
            buildCfg(methodWith(({"start_pc": 1, "end_pc": 4},)))

    def test_nonempty_table_requires_bytecode_length(self):
        method = methodWith((Handler(1, 4, 5, 0),))
        del method.bytecodes
        with self.assertRaisesRegex(ValueError, "bytecodes"):
            buildCfg(method)

    def test_handler_in_empty_method_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Exception handler 0"):
            buildCfg(methodWith((Handler(0, 1, 0, 0),), b""))

    def test_direct_edge_builder_rejects_unsplit_start_end_or_target(self):
        for handler, leaders, field in (
            (Handler(1, 4, 5, 0), [0, 4, 5], "start"),
            (Handler(1, 4, 5, 0), [0, 1, 5], "end"),
            (Handler(1, 4, 2, 0), [0, 1, 4, 5], "target"),
        ):
            with self.subTest(field=field):
                method = methodWith((handler,))
                blocks = splitBasicBlocks(method.instructions, leaders)
                before = deepcopy(blocks)
                with self.assertRaisesRegex(ValueError, f"{field}.*block"):
                    buildExceptionEdges(blocks, method)
                self.assertEqual(blocks, before)

    def test_invalid_later_handler_does_not_partially_mutate_blocks(self):
        for later in (Handler(1, 4, 99, 0), Handler(1, 4, 2, 0)):
            with self.subTest(later=later):
                method = methodWith((Handler(1, 4, 5, 0), later))
                blocks = splitBasicBlocks(method.instructions, [0, 1, 4, 5])
                before = deepcopy(blocks)
                with self.assertRaisesRegex(ValueError, "Exception handler 1"):
                    buildExceptionEdges(blocks, method)
                self.assertEqual(blocks, before)

    def test_build_does_not_rewrite_source_handler_metadata_or_instructions(self):
        method = methodWith((Handler(1, 4, 5, 3, True),))
        before = deepcopy(method)
        buildCfg(method)
        self.assertEqual(method, before)


if __name__ == "__main__":
    unittest.main()
