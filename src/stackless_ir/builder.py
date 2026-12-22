from __future__ import annotations

from src.jcvm_ir import Type

from .block_lowering import BlockLowering
from .model import (
    Argument,
    Edge,
    ExpandedMethod,
    LoweringError,
    Method,
    Value,
    ValueType,
)


class StacklessIRBuilder:
    """Заменяет стек операндов именованными значениями и параметрами блоков."""

    def build(self, source) -> Method:
        if source.signature is None:
            raise LoweringError("Method signature is required; use methodsFromCap()")
        if not source.blocks or source.entry is None:
            raise LoweringError("Empty method body is unsupported")
        blocks = {current_block.id: current_block for current_block in source.blocks}
        if len(blocks) != len(source.blocks) or source.entry not in blocks:
            raise LoweringError("Invalid or duplicate block IDs")
        if any(
            current_block.input_stack is None or current_block.output_stack is None
            for current_block in source.blocks
        ):
            raise LoweringError(
                "Unverified/unreachable block: stack types are required for every block"
            )
        if blocks[source.entry].input_stack:
            raise LoweringError("The method entry stack must be empty")
        capacity = source.nargs + source.max_locals
        arguments = self._arguments(source)
        parameters = {
            current_block.id: tuple(
                Value(f"%b{current_block.id}_p{index}", ValueType(kind))
                for index, kind in enumerate(current_block.input_stack)
            )
            for current_block in source.blocks
        }
        outgoing = {current_block.id: [] for current_block in source.blocks}
        for edge in source.edges:
            if edge.source not in blocks or edge.target not in blocks:
                raise LoweringError("Unknown edge endpoint")
            outgoing[edge.source].append(edge)
        output_blocks = []
        output_edges = []
        has_receiver = any(argument.is_receiver for argument in arguments)
        for block in source.blocks:
            lowering = BlockLowering(block, parameters[block.id], source.handlers, has_receiver)
            lowered, remaining = lowering.build(outgoing[block.id], blocks)
            output_blocks.append(lowered)
            if tuple(value.type.value for value in remaining) != tuple(block.output_stack):
                raise LoweringError(f"B{block.id}: output stack disagrees with jcvm_ir")
            for edge in outgoing[block.id]:
                values = () if edge.kind == "EXCEPTION" else remaining
                output_edges.append(
                    Edge(
                        edge.source,
                        edge.target,
                        edge.kind,
                        values,
                        edge.case_value,
                        edge.handler_index,
                    )
                )
        size = getattr(source, "bytecode_size", None)
        method_type = ExpandedMethod if size else Method
        result = method_type(
            source.name,
            source.entry,
            source.signature,
            arguments,
            capacity,
            tuple(output_blocks),
            tuple(output_edges),
            tuple(source.handlers),
            tuple(source.warnings),
            **({"bytecode_size": size} if size else {}),
        )
        result.validate()
        return result

    @staticmethod
    def _arguments(source):
        words = sum(parameter_type.slots for parameter_type in source.signature.parameters)
        receiver_words = source.nargs - words
        if receiver_words not in (0, 1):
            raise LoweringError("Signature and nargs disagree about the receiver")
        args = [Argument(0, Type("reference"), True)] if receiver_words else []
        slot = receiver_words
        for value_type in source.signature.parameters:
            if value_type.kind == "void":
                raise LoweringError("Void parameter")
            args.append(Argument(slot, value_type))
            slot += value_type.slots
        return tuple(args)
