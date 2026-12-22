from __future__ import annotations

from dataclasses import replace

from src.jcvm_ir.local_slots import validSlot

from .analysis import backendFeatures, makeBlocks
from .input import (
    LoweringError,
    readMethod,
    stackKind,
    terminatorKind,
)
from .model import (
    NUMERIC,
    Expr,
    Local,
    Method,
    Program,
    Trap,
    Unit,
    Value,
)
from .reference_types import inferReferenceTypes
from .source_validation import validateSource
from .statements import lowerStatement
from .symbols import SymbolTable

RELATIONS = {"eq", "ne", "lt", "le", "gt", "ge"}


class SootIRBuilder:
    def __init__(self, symbols: SymbolTable):
        self.symbols_ = symbols

    def build(self, method):
        return self.buildProgram([method]).methods[0]

    def buildProgram(self, methods):
        inputs = [readMethod(method) for method in methods]
        if not inputs:
            raise LoweringError("No stackless_ir methods supplied")

        config = self.symbols_
        symbols = SymbolTable(
            config.package_aid,
            config.package_version,
            config.imports,
            dict(config.class_names),
            dict(config.method_names),
            dict(config.field_names),
            dict(config.catch_types),
            dict(config.interface_signatures),
        )
        registered = [symbols.register(method) for method in inputs]
        bodies = tuple(
            MethodBuilder(symbols, method, symbol).build()
            for method, symbol in zip(inputs, registered, strict=True)
        )
        return Program(bodies, tuple(sorted(symbols.unresolved)))


class MethodBuilder:
    def __init__(self, symbols, source, symbol):
        self.symbols_, self.source_, self.symbol_ = symbols, source, symbol
        self.units_, self.locals_, self.marks_, self.traps_ = [], {}, {}, []
        self.values_ = {}
        self.boolean_sources_ = {}
        self.counter_ = 0
        self.offset_ = self.block_id_ = self.statement_id_ = None
        self.handlers_ = ()
        self.blocks_ = {source_block["id"]: source_block for source_block in source["blocks"]}
        self.edges_ = list(source["edges"])
        self.edge_destinations_ = {}
        self.bridge_jobs_ = []
        self.source_map_ = {}
        self.slot_reference_types_ = {}
        self.value_reference_types_ = {}

    def error(self, message):
        raise LoweringError(f"{self.source_['name']} B{self.block_id_} @{self.offset_}: {message}")

    def mark(self, name):
        if name in self.marks_:
            self.error(f"Duplicate label {name}")
        self.marks_[name] = len(self.units_)

    def fresh(self, prefix="t", data_type="int"):
        self.counter_ += 1
        return self.local(f"{prefix}{self.counter_}", data_type)

    def freshMark(self):
        self.counter_ += 1
        return f"generated_{self.counter_}"

    def local(self, name, data_type):
        if name in self.locals_ and self.locals_[name] != data_type:
            self.error(f"Conflicting local types for {name}")
        self.locals_[name] = data_type
        return Value("local", data_type, name=name)

    @staticmethod
    def constant(value, data_type="int"):
        return Value("constant", data_type, value=value)

    def emit(self, unit_kind, **kwargs):
        self.units_.append(
            Unit(
                len(self.units_),
                unit_kind,
                self.offset_,
                self.block_id_,
                self.statement_id_,
                handlers=self.handlers_,
                **kwargs,
            )
        )

    def assign(self, right, target=None):
        target = target or self.fresh(data_type=right.type)
        self.emit("assign", left=target, right=right)
        return target

    def cast(self, value, data_type):
        if value.type == data_type:
            return value
        if value.kind == "constant" and value.value is None and data_type not in NUMERIC:
            return self.assign(value, self.fresh(data_type=data_type))

        if value.kind != "local":
            value = self.assign(value)
        return self.assign(Expr("cast", data_type, (value,)))

    def intValue(self, value):
        if value.type not in NUMERIC:
            self.error(f"Expected numeric value, got {value.type}")
        result = self.cast(value, "int")
        if value.type == "boolean":
            self.boolean_sources_[result] = value
        return result

    def narrow(self, value, data_type="short"):
        return self.intValue(self.cast(value, data_type))

    def declared(self, value, data_type):
        if data_type == "boolean":
            if value.type == "boolean":
                return value
            if value in self.boolean_sources_:
                return self.boolean_sources_[value]
            if value.kind == "constant" and value.value in (0, 1):
                return self.constant(value.value, "boolean")

            self.error(
                "Dynamic short -> boolean requires a proven 0/1 value; unsupported in this version"
            )
        return self.cast(value, data_type)

    def slot(self, index, source_type):
        stack_kind = stackKind(source_type)
        if not validSlot(self.source_["local_slot_count"], index, stack_kind):
            self.error(f"Invalid local slot {index}")
        return self.local(
            f"l{index}_{stack_kind}",
            self.slot_reference_types_.get(index, "java.lang.Object")
            if stack_kind == "reference"
            else "int",
        )

    def operand(self, operand):
        if "name" in operand:
            key = (self.block_id_, operand["name"])
            if key not in self.values_:
                self.error(
                    f"Undefined or cross-block value {operand['name']}; use a block parameter"
                )
            return self.values_[key]
        if "value" not in operand:
            self.error(f"Malformed operand {operand!r}")
        stack_kind, value = stackKind(operand["type"]), operand["value"]
        if stack_kind == "reference":
            if value is not None:
                self.error("Only null reference constants are supported")
            return self.constant(None, "null")
        if type(value) is not int:
            self.error("Integer constant required")
        bits = 16 if stack_kind == "short" else 32
        if not -(1 << (bits - 1)) <= value < (1 << (bits - 1)):
            self.error(f"Constant {value} is outside signed {bits}-bit range")
        return self.constant(value)

    def result(self, statement, value):
        result = statement.get("result")
        if result is None:
            self.error(f"{statement['op']} requires a result")
        key = (self.block_id_, result["name"])
        if key in self.values_:
            self.error(f"Duplicate value definition {result['name']}")
        stack_kind = stackKind(result["type"])
        if (value.type in NUMERIC) != (stack_kind != "reference"):
            self.error(f"Result type mismatch for {result['name']}")
        self.values_[key] = value

    def finishNumeric(self, statement, value):
        stack_kind = stackKind(statement["result"]["type"])
        if stack_kind not in ("short", "int"):
            self.error("Numeric result required")
        self.result(
            statement, self.narrow(value) if stack_kind == "short" else self.intValue(value)
        )

    def checkArity(self, statement, operands, count, result):
        if len(operands) != count or (statement.get("result") is not None) != result:
            self.error(f"{statement['op']}: expected {count} operands, result={result}")

    def prepareParameters(self):
        for block in self.source_["blocks"]:
            for index, parameter in enumerate(block["parameters"]):
                stack_kind = stackKind(parameter["type"])
                name = f"b{block['id']}_p{index}"
                data_type = (
                    self.value_reference_types_.get(
                        (block["id"], parameter["name"]), "java.lang.Object"
                    )
                    if stack_kind == "reference"
                    else "int"
                )
                self.values_[(block["id"], parameter["name"])] = self.local(name, data_type)

    def prepareEdges(self):
        for index, edge in enumerate(self.edges_):
            if edge["kind"] == "EXCEPTION":
                continue
            args = edge.get("arguments", [])
            target = self.blocks_[edge["target"]]
            if len(args) != len(target["parameters"]):
                self.error("Edge argument count differs from block parameter count")
            if args:
                mark = f"edge_{index}"
                self.bridge_jobs_.append((mark, edge))
            else:
                mark = f"block_{edge['target']}"
            self.edge_destinations_[index] = mark

    def normalEdges(self, block):
        return [
            (index, graph_edge)
            for index, graph_edge in enumerate(self.edges_)
            if graph_edge["source"] == block and graph_edge["kind"] != "EXCEPTION"
        ]

    def lowerTerminator(self, block):
        terminator = block["terminator"]
        self.offset_, self.statement_id_ = terminator["offset"], "terminator"
        self.handlers_ = tuple(terminator.get("handler_indices", ()))
        args = tuple(self.operand(operand_data) for operand_data in terminator.get("operands", []))
        edges = self.normalEdges(block["id"])
        terminator_kind = terminatorKind(terminator)
        if terminator_kind == "branch":
            branches = {
                graph_edge["kind"]: self.edge_destinations_[index] for index, graph_edge in edges
            }
            if (
                len(edges) != 2
                or set(branches) != {"CONDITIONAL_TRUE", "CONDITIONAL_FALSE"}
                or len(args) != 2
                or terminator.get("relation") not in RELATIONS
            ):
                self.error("branch requires two operands, a relation, and true/false edges")
            self.emit(
                "if",
                right=Expr("condition", "boolean", args, terminator["relation"]),
                target=branches["CONDITIONAL_TRUE"],
            )
            self.emit("goto", target=branches["CONDITIONAL_FALSE"])
        elif terminator_kind == "goto":
            if (
                len(edges) != 1
                or args
                or edges[0][1]["kind"] not in ("GOTO", "FALLTHROUGH", "UNCONDITIONAL")
            ):
                self.error("goto requires exactly one normal successor and no operands")
            self.emit("goto", target=self.edge_destinations_[edges[0][0]])
        elif terminator_kind == "switch":
            defaults = [
                self.edge_destinations_[index]
                for index, graph_edge in edges
                if graph_edge["kind"] == "SWITCH_DEFAULT"
            ]
            cases = [
                (graph_edge["case_value"], self.edge_destinations_[index])
                for index, graph_edge in edges
                if graph_edge["kind"] == "SWITCH_CASE"
            ]
            if (
                len(args) != 1
                or len(defaults) != 1
                or len(cases) != len(edges) - 1
                or len({case_value for case_value, _ in cases}) != len(cases)
                or any(type(case_value) is not int for case_value, _ in cases)
            ):
                self.error("Malformed switch edges")
            self.emit(
                "switch",
                right=self.intValue(args[0]),
                cases=tuple(sorted(cases)),
                default_target=defaults[0],
            )
        elif terminator_kind == "return":
            if edges or len(args) != (self.symbol_.returns != "void"):
                self.error("return operands/edges disagree with method signature")
            self.emit(
                "return" if args else "return_void",
                right=self.declared(args[0], self.symbol_.returns) if args else None,
            )
        elif terminator_kind == "throw":
            if edges or len(args) != 1:
                self.error("throw requires one operand and no normal edges")
            self.emit("throw", right=self.cast(args[0], "java.lang.Throwable"))
        else:
            self.error(f"Unsupported terminator {terminator_kind!r}")

    def prologue(self):
        self.mark("entry")
        parameter_index = 0
        for argument in self.source_["arguments"]:
            declared = (
                self.symbol_.owner
                if argument["is_receiver"]
                else self.symbols_.typeName(argument["declared_type"])
            )
            value = self.fresh("arg", declared)
            right_operand = Value(
                "this" if argument["is_receiver"] else "parameter",
                declared,
                index=None if argument["is_receiver"] else parameter_index,
            )
            self.emit("identity", left=value, right=right_operand)
            if not argument["is_receiver"]:
                parameter_index += 1
            target = self.slot(argument["slot"], argument["declared_type"])
            self.assign(self.intValue(value) if declared in NUMERIC else value, target)
        self.emit("goto", target=f"block_{self.source_['entry']}")

    def collectTraps(self, begin, handler_indices):
        for index in handler_indices:
            handler = self.source_["handlers"][index]
            self.traps_.append(
                Trap(
                    begin,
                    len(self.units_),
                    f"handler_{index}",
                    self.symbols_.catchType(handler["catch_type_index"]),
                    index,
                    bool(handler["stop_bit"]),
                )
            )

    def edgeBridges(self):
        self.handlers_ = ()
        self.offset_ = self.statement_id_ = None
        for mark, edge in self.bridge_jobs_:
            self.block_id_ = edge["source"]
            self.mark(mark)
            parameters = self.blocks_[edge["target"]]["parameters"]

            sources = [
                self.assign(
                    self.operand(edge_argument),
                    self.fresh("edge", self.operand(edge_argument).type),
                )
                for edge_argument in edge["arguments"]
            ]
            for parameter, value in zip(parameters, sources, strict=True):
                self.assign(value, self.values_[(edge["target"], parameter["name"])])
            self.emit("goto", target=f"block_{edge['target']}")

    def exceptionBridges(self):
        self.handlers_ = ()
        self.offset_ = self.statement_id_ = self.block_id_ = None
        used = sorted({trap.priority for trap in self.traps_})
        for index in used:
            handler = self.source_["handlers"][index]
            target_blocks = [
                source_block
                for source_block in self.source_["blocks"]
                if source_block["start_offset"] == handler["target"]
            ]
            if (
                len(target_blocks) != 1
                or len(target_blocks[0]["parameters"]) != 1
                or stackKind(target_blocks[0]["parameters"][0]["type"]) != "reference"
            ):
                self.error("Exception handler must have exactly one reference block parameter")
            target = target_blocks[0]
            self.mark(f"handler_{index}")
            data_type = self.symbols_.catchType(handler["catch_type_index"])
            caught = self.fresh("caught", data_type)
            self.emit("identity", left=caught, right=Value("caught_exception", data_type))
            self.assign(caught, self.values_[(target["id"], target["parameters"][0]["name"])])
            self.emit("goto", target=f"block_{target['id']}")

    def build(self):
        validateSource(self.source_)
        self.slot_reference_types_, self.value_reference_types_ = inferReferenceTypes(
            self.source_, self.symbols_, self.symbol_.owner
        )
        self.prepareParameters()
        self.prepareEdges()
        self.prologue()
        for block in self.source_["blocks"]:
            self.block_id_ = block["id"]
            for offset in block.get("source_offsets", ()):
                self.source_map_.setdefault(offset, [])
            self.mark(f"block_{block['id']}")
            for statement in block["statements"]:
                self.offset_, self.statement_id_ = statement["offset"], str(statement["id"])
                self.handlers_ = tuple(statement.get("handler_indices", ()))
                begin = len(self.units_)
                lowerStatement(self, statement)
                self.source_map_.setdefault(self.offset_, []).extend(range(begin, len(self.units_)))
                if statement.get("may_throw", False):
                    self.collectTraps(begin, self.handlers_)
            begin = len(self.units_)
            self.lowerTerminator(block)
            self.source_map_.setdefault(self.offset_, []).extend(range(begin, len(self.units_)))
            if terminatorKind(block["terminator"]) == "throw":
                self.collectTraps(begin, self.handlers_)
        self.edgeBridges()
        self.exceptionBridges()

        def resolve(label):
            if label not in self.marks_:
                self.error(f"Unknown label {label}")
            return self.marks_[label]

        units = tuple(
            replace(
                unit,
                target=resolve(unit.target) if unit.target is not None else None,
                cases=tuple(
                    (operand_value, resolve(declared_type))
                    for operand_value, declared_type in unit.cases
                ),
                default_target=resolve(unit.default_target)
                if unit.default_target is not None
                else None,
            )
            for unit in self.units_
        )
        size = self.source_.get("bytecode_size")
        if size:
            units = tuple(
                replace(unit, offset=unit.offset % size) if unit.offset is not None else unit
                for unit in units
            )
            source_map = {}
            for offset, labels in self.source_map_.items():
                source_map.setdefault(offset % size, []).extend(labels)
            self.source_map_ = source_map
        traps = tuple(
            replace(declared_type, handler=resolve(declared_type.handler))
            for declared_type in self.traps_
        )
        result = Method(
            self.source_["name"],
            self.symbol_,
            tuple(
                Local(local_name, declared_type)
                for local_name, declared_type in self.locals_.items()
            ),
            units,
            makeBlocks(units, traps),
            traps,
            tuple(
                (start_offset, tuple(labels))
                for start_offset, labels in sorted(self.source_map_.items())
            ),
            tuple(self.source_.get("warnings", ())),
            backendFeatures(units, traps),
        )
        result.validate()
        return result
