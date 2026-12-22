from collections import deque

from src.jcvm_ir.local_slots import (
    hasLocal,
    mergeLocals,
    slotCount,
    storeLocal,
    validSlot,
)
from src.stackless_ir.model import THROWING_ARITHMETIC, THROWING_OPERATIONS

from .input import LoweringError, operationName, stackKind, terminatorKind


def validateSource(method):
    SourceValidator(method).validate()


class SourceValidator:
    """Проверяет входной Stackless IR до создания выражений Soot."""

    def __init__(self, method):
        self.method_ = method
        self.blocks_ = {block["id"]: block for block in method["blocks"]}
        self.handlers_ = method["handlers"]
        self.handler_blocks_ = {}
        self.normal_edges_ = {block_id: [] for block_id in self.blocks_}
        self.exception_edges_ = set()

    def fail(self, message):
        raise LoweringError(f"{self.method_['name']}: {message}")

    def validate(self):
        self.checkLayout()
        self.indexEdges()
        for block in self.blocks_.values():
            self.checkBlock(block)
        self.checkLocals(self.argumentSlots())

    def checkLayout(self):
        method = self.method_
        blocks = self.blocks_
        if len(blocks) != len(method["blocks"]) or not blocks or method["entry"] not in blocks:
            self.fail("Missing entry, duplicate blocks, or empty method")
        if any(type(block_id) is not int or block_id < 0 for block_id in blocks):
            self.fail("Block ids must be non-negative integers")
        starts = {block["start_offset"]: block for block in blocks.values()}
        if len(starts) != len(blocks):
            self.fail("Duplicate source block offsets")
        if blocks[method["entry"]]["parameters"]:
            self.fail("Method entry stack must be empty")
        nlocals = method["local_slot_count"]
        if type(nlocals) is not int or nlocals < 0:
            self.fail("Invalid local_slot_count")
        for index, handler in enumerate(self.handlers_):
            if not (0 <= handler["start"] < handler["end"]) or handler["target"] not in starts:
                self.fail("Invalid handler interval or target")
            target = starts[handler["target"]]
            if (
                len(target["parameters"]) != 1
                or stackKind(target["parameters"][0]["type"]) != "reference"
            ):
                self.fail("Handler needs a single reference parameter")
            self.handler_blocks_[index] = target["id"]

    def indexEdges(self):
        for edge in self.method_["edges"]:
            source, target = edge["source"], edge["target"]
            if source not in self.blocks_ or target not in self.blocks_:
                self.fail("Dangling edge")
            if edge["kind"] == "EXCEPTION":
                index = edge.get("handler_index")
                if self.handler_blocks_.get(index) != target or edge.get("arguments"):
                    self.fail("Malformed exceptional edge")
                self.exception_edges_.add((source, index))
            else:
                self.normal_edges_[source].append(edge)

    def checkHandlers(self, operation, block_id):
        handlers = self.handlers_
        indices = operation.get("handler_indices", [])
        if list(indices) != sorted(set(indices)):
            self.fail("Handler annotations must preserve table order, without duplicates")
        for index in indices:
            if type(index) is not int or not 0 <= index < len(handlers):
                self.fail("Unknown handler index")
            exception_handler = handlers[index]
            if not exception_handler["start"] <= operation["offset"] < exception_handler["end"]:
                self.fail("Handler annotation outside protected interval")
        throws = operation.get("may_throw", False) or (
            "kind" in operation and terminatorKind(operation) == "throw"
        )
        if throws:
            expected = [
                position_index
                for position_index, exception_handler in enumerate(handlers)
                if exception_handler["start"] <= operation["offset"] < exception_handler["end"]
            ]
            if list(indices) != expected:
                self.fail("Throwing operation is missing an applicable handler annotation")
            for index in indices:
                if (block_id, index) not in self.exception_edges_:
                    kind = "throw" if "kind" in operation else "throwing statement"
                    self.fail(f"Missing exception edge for {kind}")

    def operandKind(self, operand, defined):
        result = stackKind(operand["type"])
        if result == "void":
            self.fail("Void operand")
        if "name" in operand:
            if defined.get(operand["name"]) != result:
                self.fail(f"Undefined, mistyped or cross-block value: {operand['name']}")
        elif "value" not in operand:
            self.fail("Operand needs name or value")
        return result

    def checkBlock(self, block):
        block_id = block["id"]
        defined = {}
        for param in block["parameters"]:
            if param["name"] in defined:
                self.fail("Duplicate block parameter")
            defined[param["name"]] = stackKind(param["type"])
        statement_ids = set()
        for statement in block["statements"]:
            if statement["id"] in statement_ids:
                self.fail("Duplicate statement id within block")
            statement_ids.add(statement["id"])
            for operand in statement.get("operands", []):
                self.operandKind(operand, defined)
            operation = operationName(statement)
            can_throw = operation in THROWING_OPERATIONS or (
                operation == "binary" and statement.get("mode") in THROWING_ARITHMETIC
            )
            if can_throw and not statement.get("may_throw", False):
                self.fail(
                    f"{operation} must be marked may_throw; exception semantics cannot be dropped"
                )
            self.checkHandlers(statement, block_id)
            result = statement.get("result")
            if result is not None:
                if result["name"] in defined:
                    self.fail("A value is defined twice")
                defined[result["name"]] = stackKind(result["type"])
        terminator = block["terminator"]
        for operand in terminator.get("operands", []):
            self.operandKind(operand, defined)
        self.checkHandlers(terminator, block_id)
        for edge in self.normal_edges_[block_id]:
            arguments = edge.get("arguments", [])
            parameters = self.blocks_[edge["target"]]["parameters"]
            if len(arguments) != len(parameters):
                self.fail("Edge argument count mismatch")
            for argument, parameter in zip(arguments, parameters, strict=True):
                if self.operandKind(argument, defined) != stackKind(parameter["type"]):
                    self.fail("Edge argument type mismatch")

    def argumentSlots(self):
        method = self.method_
        nlocals = method["local_slot_count"]
        initial = (None,) * nlocals
        receivers = [
            argument_descriptor
            for argument_descriptor in method["arguments"]
            if argument_descriptor["is_receiver"]
        ]
        if (
            len(receivers) > 1
            or receivers
            and (receivers[0]["slot"] != 0 or method["arguments"][0] != receivers[0])
        ):
            self.fail("Invalid receiver placement")
        expected_args = method["signature"]["parameters"]
        actual_args = [
            argument_descriptor["declared_type"]
            for argument_descriptor in method["arguments"]
            if not argument_descriptor["is_receiver"]
        ]
        if actual_args != expected_args:
            self.fail("Arguments disagree with signature")
        next_slot = 0
        for argument in method["arguments"]:
            stack_kind = stackKind(argument["declared_type"])
            width = slotCount(stack_kind)
            slot = argument["slot"]
            if (
                slot != next_slot
                or not validSlot(nlocals, slot, stack_kind)
                or argument["is_receiver"]
                and stack_kind != "reference"
            ):
                self.fail("Invalid argument slot layout")
            initial = storeLocal(initial, slot, stack_kind)
            next_slot += width
        return initial

    def applyLocal(self, state, statement, block_id):
        operation = operationName(statement)
        if operation == "load_local":
            index = statement["local_index"]
            kind = stackKind(statement["result"]["type"])
            if not hasLocal(state, index, kind):
                self.fail(
                    f"B{block_id} @{statement['offset']}: uninitialized or mistyped local {index}"
                )
        elif operation == "store_local":
            kind = stackKind(statement["semantic_type"])
            operands = statement["operands"]
            if len(operands) != 1 or stackKind(operands[0]["type"]) != kind:
                self.fail("Local store type mismatch")
            index = statement["local_index"]
            if not validSlot(len(state), index, kind):
                self.fail(f"Local slot {index} out of bounds")
            return storeLocal(state, index, kind)
        return state

    def checkLocals(self, initial):
        entry = self.method_["entry"]
        entries = {entry: initial}
        queue = deque([entry])

        def propagate(target, state):
            merged = mergeLocals(entries.get(target), state)
            if entries.get(target) != merged:
                entries[target] = merged
                queue.append(target)

        while queue:
            block_id = queue.popleft()
            state = entries[block_id]
            block = self.blocks_[block_id]
            for statement in block["statements"]:
                if statement.get("may_throw"):
                    for index in statement.get("handler_indices", []):
                        propagate(self.handler_blocks_[index], state)
                state = self.applyLocal(state, statement, block_id)
            if terminatorKind(block["terminator"]) == "throw":
                for index in block["terminator"].get("handler_indices", []):
                    propagate(self.handler_blocks_[index], state)
            for edge in self.normal_edges_[block_id]:
                propagate(edge["target"], state)
