from collections import Counter, deque
from dataclasses import replace

from src.cfg_generator.analysis.subroutines import analyzeSubroutines

from .lowering import lower
from .model import (
    Block,
    Edge,
    ExpandedMethodIR,
    Handler,
    IRValidationError,
    MethodIR,
    Op,
)
from .stack import applyStackOperation
from .subroutines import expandSubroutines

TERMINATORS = {Op.BRANCH, Op.GOTO, Op.SWITCH, Op.RETURN, Op.THROW}


class IRBuilder:
    def __init__(self, resolver=None):
        self.resolver_ = resolver

    def build(self, method, cfg=None):
        for name in ("max_stack", "nargs", "max_locals"):
            value = getattr(method, name, None)
            if not isinstance(value, int) or value < 0:
                raise IRValidationError(f"Missing/invalid {name}; use methodsFromCap(cap_file)")
        handlers = getattr(method, "exception_handlers", None)
        if handlers is None:
            raise IRValidationError("Missing exception metadata; use methodsFromCap(cap_file)")
        handlers = tuple(handlers)
        if any(not isinstance(handler, Handler) for handler in handlers):
            raise IRValidationError("Handlers must use method-local offsets: src.jcvm_ir.Handler")
        operations = self._lowerInstructions(method)
        try:
            plan = analyzeSubroutines(method)
        except ValueError as error:
            raise IRValidationError(str(error)) from error
        if plan:
            operations = [
                replace(item, targets=plan.returns[item.offset]) if item.mnemonic == "ret" else item
                for item in operations
            ]
        blocks = self._buildBlocks(operations, handlers, len(method.bytecodes))
        if not blocks:
            raise IRValidationError(
                "Empty body: abstract/native methods must be filtered before IR"
            )
        edges = self._buildEdges(blocks, handlers)
        method_type = ExpandedMethodIR if plan else MethodIR
        ir = method_type(
            getattr(method, "name", str(method.token)),
            blocks,
            edges,
            handlers,
            0,
            method.max_stack,
            method.nargs,
            method.max_locals,
            getattr(method, "signature", None),
        )
        if ir.signature is None:
            ir.warnings.append("Method signature unavailable: return type is not checked")
        if cfg is not None:
            self._checkCfg(cfg, ir, method)
        if plan:
            ir.bytecode_size = len(method.bytecodes)
            ir.blocks, ir.handlers = expandSubroutines(blocks, handlers, plan, ir.bytecode_size)
            ir.edges = self._buildEdges(ir.blocks, ir.handlers)
        self._verifyStacks(ir)
        return ir

    def _lowerInstructions(self, method):
        instructions = method.instructions
        operations = []
        end = 0
        for instruction in instructions:
            if instruction.offset != end:
                raise IRValidationError(
                    f"Noncontiguous instruction at {instruction.offset}; expected {end}"
                )
            try:
                operation, size = lower(instruction, self.resolver_)
            except (KeyError, TypeError, IndexError) as exc:
                raise IRValidationError(
                    f"Malformed operands at {instruction.offset}: {instruction.mnemonic}"
                ) from exc
            if end >= len(method.bytecodes) or method.bytecodes[end] != instruction.opcode:
                raise IRValidationError(f"Opcode/source mismatch at {end}")
            operations.append(operation)
            end += size
        if end != len(method.bytecodes):
            raise IRValidationError(
                f"Instruction coverage {end} != bytecode length {len(method.bytecodes)}"
            )
        return operations

    def _buildBlocks(self, operations, handlers, end):
        offsets = {operation.offset for operation in operations}
        leaders = {0} if operations else set()
        for position, operation in enumerate(operations):
            for target in operation.targets:
                if target not in offsets:
                    raise IRValidationError(f"Invalid branch target {target} at {operation.offset}")
                leaders.add(target)
            if operation.op in TERMINATORS and position + 1 < len(operations):
                leaders.add(operations[position + 1].offset)
        for handler in handlers:
            if (
                handler.start not in offsets
                or handler.end not in offsets | {end}
                or handler.target not in offsets
                or handler.start >= handler.end
            ):
                raise IRValidationError(f"Invalid exception range {handler}")
            if self.resolver_ and handler.catch_type_index:
                self.resolver_.resolve(handler.catch_type_index, (1,))
            leaders.update((handler.start, handler.target))
            if handler.end < end:
                leaders.add(handler.end)
        blocks = []
        for operation in operations:
            if operation.offset in leaders:
                blocks.append(Block(len(blocks), operation.offset, []))
            blocks[-1].operations.append(operation)
        return blocks

    @staticmethod
    def _buildEdges(blocks, handlers):
        by_offset = {block.start: block.id for block in blocks}
        edges = []

        def addEdge(source, target, kind, case=None):
            edges.append(Edge(source, by_offset[target], kind, case))

        for position, block in enumerate(blocks):
            operation = block.operations[-1]

            if operation.op == Op.BRANCH:
                addEdge(block.id, operation.targets[0], "CONDITIONAL_TRUE")
                if position + 1 == len(blocks):
                    raise IRValidationError("Conditional branch falls off method")
                addEdge(block.id, blocks[position + 1].start, "CONDITIONAL_FALSE")
            elif operation.op == Op.GOTO:
                for target in operation.targets:
                    addEdge(block.id, target, "GOTO")
            elif operation.op == Op.SWITCH:
                addEdge(block.id, operation.targets[0], "SWITCH_DEFAULT")
                for value, target in operation.cases:
                    addEdge(block.id, target, "SWITCH_CASE", value)
            elif operation.op not in (Op.RETURN, Op.THROW):
                if position + 1 == len(blocks):
                    raise IRValidationError(f"Method falls off end at {operation.offset}")
                addEdge(block.id, blocks[position + 1].start, "FALLTHROUGH")
            for handler_index, handler in enumerate(handlers):
                if handler.start <= block.start < handler.end:
                    edges.append(
                        Edge(
                            block.id,
                            by_offset[handler.target],
                            "EXCEPTION",
                            handler_index=handler_index,
                        )
                    )
        return edges

    @staticmethod
    def _checkCfg(cfg, ir, method):
        actual = [
            [
                (instruction.offset, instruction.mnemonic, instruction.operands)
                for instruction in block.instructions
            ]
            for block in cfg.blocks
        ]
        source = {instruction.offset: instruction for instruction in method.instructions}
        expected = [
            [
                (operation.offset, operation.mnemonic, source[operation.offset].operands)
                for operation in block.operations
            ]
            for block in ir.blocks
        ]
        if actual != expected:
            raise IRValidationError("Input CFG blocks do not match normalized control flow")
        if not cfg.blocks or cfg.entry_block != cfg.blocks[0].id:
            raise IRValidationError("Invalid input CFG entry")
        block_offsets = {block.id: block.start_offset for block in cfg.blocks}
        if len(block_offsets) != len(cfg.blocks):
            raise IRValidationError("Duplicate input CFG block IDs")
        try:
            old = Counter(
                (
                    block_offsets[graph_edge.source],
                    block_offsets[graph_edge.target],
                    graph_edge.edge_type.name,
                )
                for graph_edge in cfg.edges
                if graph_edge.edge_type.name != "EXCEPTION"
            )
        except KeyError as exc:
            raise IRValidationError("Invalid CFG edge endpoint") from exc
        new = Counter(
            (
                ir.blocks[graph_edge.source].start,
                ir.blocks[graph_edge.target].start,
                "SWITCH" if graph_edge.kind.startswith("SWITCH") else graph_edge.kind,
            )
            for graph_edge in ir.edges
            if graph_edge.kind != "EXCEPTION"
        )
        if old != new:
            raise IRValidationError("Input CFG normal edges differ from instruction semantics")

    @staticmethod
    def _verifyStacks(ir):
        queue = deque([ir.entry])
        ir.blocks[ir.entry].input_stack = ()
        adjacency = {block.id: [] for block in ir.blocks}
        for graph_edge in ir.edges:
            adjacency[graph_edge.source].append(graph_edge)

        for block in ir.blocks:
            for operation in block.operations:
                if (
                    operation.op in (Op.LOAD, Op.STORE, Op.INCREMENT)
                    and operation.args[0] + operation.value_type.slots > ir.nargs + ir.max_locals
                ):
                    raise IRValidationError(f"Local index out of bounds at {operation.offset}")
                if (
                    operation.op == Op.RETURN
                    and ir.signature
                    and operation.value_type.stack_kind != ir.signature.returns.stack_kind
                ):
                    raise IRValidationError(f"Return type mismatch at {operation.offset}")

        def checkLimit(stack, block_id):
            if sum(2 if item_type == "int" else 1 for item_type in stack) > ir.max_stack:
                raise IRValidationError(f"max_stack exceeded in B{block_id}")

        while queue:
            block = ir.blocks[queue.popleft()]
            stack = list(block.input_stack)

            checkLimit(stack, block.id)
            for operation in block.operations:
                if operation.mnemonic == "jsr":
                    checkLimit([*stack, "returnAddress"], block.id)
                if operation.op == Op.STACK:
                    applyStackOperation(stack, operation, lambda kind: 2 if kind == "int" else 1)
                else:
                    expected = [value_type.stack_kind for value_type in operation.pops]
                    if len(stack) < len(expected) or (
                        expected and stack[-len(expected) :] != expected
                    ):
                        raise IRValidationError(
                            f"Stack type/height mismatch at {operation.offset}: {stack}, requires {expected}"
                        )
                    if expected:
                        del stack[-len(expected) :]
                    stack.extend(value_type.stack_kind for value_type in operation.pushes)
                checkLimit(stack, block.id)
            block.output_stack = tuple(stack)
            for graph_edge in adjacency[block.id]:
                outgoing = ("reference",) if graph_edge.kind == "EXCEPTION" else tuple(stack)
                target = ir.blocks[graph_edge.target]
                if target.input_stack is None:
                    target.input_stack = outgoing
                    queue.append(target.id)
                elif target.input_stack != outgoing:
                    raise IRValidationError(
                        f"Incompatible stack at merge B{target.id}: {target.input_stack} vs {outgoing}"
                    )
        for block in ir.blocks:
            if block.input_stack is None:
                ir.warnings.append(f"Unreachable block B{block.id}: stack not checked")
