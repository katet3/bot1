from __future__ import annotations

from dataclasses import replace

from .input import (
    LoweringError,
    kind,
    operationName,
    readMethod,
    stackKind,
    terminatorKind,
)
from .model import Block, Expr, Local, Method, Program, Trap, Unit, Value
from .symbols import SymbolTable

NUMERIC = {"byte", "short", "boolean", "int"}
RELATIONS = {"eq", "ne", "lt", "le", "gt", "ge"}
BINARY = {"add", "sub", "mul", "div", "rem", "and", "or", "xor", "shl", "shr", "ushr"}


class SootIRBuilder:
    def __init__(self, symbols: SymbolTable):
        self.symbols_ = symbols

    def build(self, method):
        return self.buildProgram([method]).methods[0]

    def buildProgram(self, methods):
        inputs = [readMethod(method) for method in methods]
        if not inputs:
            raise LoweringError("No jvm_like_ir methods supplied")

        config = self.symbols_
        symbols = SymbolTable(
            config.package_aid,
            config.package_version,
            config.imports,
            dict(config.class_names),
            dict(config.method_names),
            dict(config.field_names),
            dict(config.catch_types),
        )
        registered = [symbols.register(method) for method in inputs]
        bodies = tuple(
            MethodBuilder(symbols, method, symbol).build() for method, symbol in zip(inputs, registered)
        )
        return Program(bodies, tuple(sorted(symbols.unresolved)))


class MethodBuilder:
    def __init__(self, symbols, source, symbol):
        self.symbols_, self.source_, self.symbol_ = symbols, source, symbol
        self.units_, self.locals_, self.marks_, self.traps_ = [], {}, {}, []
        self.values_ = {}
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
        return self.cast(value, "int")

    def narrow(self, value, data_type="short"):
        return self.intValue(self.cast(value, data_type))

    def declared(self, value, data_type):
        if data_type == "boolean":
            if value.type == "boolean":
                return value
            if value.kind == "constant" and value.value in (0, 1):
                return self.constant(value.value, "boolean")

            self.error(
                "Dynamic short -> boolean requires a proven 0/1 value; unsupported in this version"
            )
        return self.cast(value, data_type)

    def slot(self, index, source_type):
        stack_kind = stackKind(source_type)
        if (
            type(index) is not int
            or index < 0
            or index + (2 if stack_kind == "int" else 1) > self.source_["local_slot_count"]
        ):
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
                self.error(f"Undefined or cross-block value {operand['name']}; use a block parameter")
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
        self.result(statement, self.narrow(value) if stack_kind == "short" else self.intValue(value))

    def checkArity(self, statement, operands, count, result):
        if len(operands) != count or (statement.get("result") is not None) != result:
            self.error(f"{statement['op']}: expected {count} operands, result={result}")

    def lowerStatement(self, statement):
        current_operation = operationName(statement)
        args = tuple(self.operand(operand_data) for operand_data in statement.get("operands", []))
        semantic = statement.get("semantic_type")
        mode = statement.get("mode")
        if current_operation == "load_local":
            self.checkArity(statement, args, 0, True)
            self.result(
                statement, self.assign(self.slot(statement["local_index"], statement["result"]["type"]))
            )
        elif current_operation == "store_local":
            self.checkArity(statement, args, 1, False)
            if semantic is None:
                self.error("store_local needs semantic_type")
            target = self.slot(statement["local_index"], semantic)
            self.assign(args[0], target)
        elif current_operation in ("copy", "const"):
            self.checkArity(statement, args, 1, True)
            self.result(statement, args[0])
        elif current_operation == "binary" or current_operation in BINARY:
            self.checkArity(statement, args, 2, True)
            operation = mode if current_operation == "binary" else current_operation
            if operation not in BINARY:
                self.error(f"Unsupported binary operation {operation}")
            left, right = map(self.intValue, args)
            if operation in ("shl", "shr", "ushr"):
                right = self.assign(Expr("binary", "int", (right, self.constant(31)), "and"))
            raw = self.assign(Expr("binary", "int", (left, right), operation))
            self.finishNumeric(statement, raw)
        elif current_operation in ("unary", "neg"):
            self.checkArity(statement, args, 1, True)
            if current_operation == "unary" and mode != "neg":
                self.error(f"Unsupported unary operation {mode}")
            self.finishNumeric(
                statement, self.assign(Expr("unary", "int", (self.intValue(args[0]),), "neg"))
            )
        elif current_operation == "checkcast":
            self.checkArity(statement, args, 1, True)
            target = self.symbols_.typeName(semantic)
            if target in NUMERIC or target == "void":
                self.error("checkcast requires a reference target")
            self.result(statement, self.cast(args[0], target))
        elif current_operation in ("convert", "cast"):
            self.checkArity(statement, args, 1, True)
            target = (
                kind(semantic)
                if semantic
                else {"s2b": "byte", "i2b": "byte", "i2s": "short", "s2i": "int"}.get(mode)
            )
            if target not in ("byte", "short", "int"):
                self.error(f"Unsupported numeric conversion {mode}/{target}")
            value = self.intValue(args[0])
            self.result(statement, self.narrow(value, target) if target != "int" else value)
        elif current_operation in ("compare", "cmp"):
            self.checkArity(statement, args, 2, True)
            if mode not in (None, "signed"):
                self.error("Only signed integer compare is supported")
            left, right = map(self.intValue, args)
            result = self.fresh()
            less, greater, done = self.freshMark(), self.freshMark(), self.freshMark()
            self.emit("if", right=Expr("condition", "boolean", (left, right), "lt"), target=less)
            self.emit("if", right=Expr("condition", "boolean", (left, right), "gt"), target=greater)
            self.assign(self.constant(0), result)
            self.emit("goto", target=done)
            self.mark(less)
            self.assign(self.constant(-1), result)
            self.emit("goto", target=done)
            self.mark(greater)
            self.assign(self.constant(1), result)
            self.mark(done)
            self.result(statement, result)
        elif current_operation in ("load_field", "store_field"):
            reference = self.symbols_.fieldReference(statement["reference"], mode)
            receivers = 0 if reference.is_static else 1
            self.checkArity(
                statement,
                args,
                receivers + (current_operation == "store_field"),
                current_operation == "load_field",
            )
            base = () if reference.is_static else (self.cast(args[0], reference.owner),)
            field = Expr("field", reference.type, base, field=reference)
            if current_operation == "load_field":
                value = self.assign(field)
                self.result(statement, self.intValue(value) if reference.type in NUMERIC else value)
            else:
                self.assign(self.declared(args[-1], reference.type), field)
        elif current_operation in ("array_load", "array_store"):
            self.checkArity(
                statement,
                args,
                2 if current_operation == "array_load" else 3,
                current_operation == "array_load",
            )
            if semantic is None:
                self.error("Array operation needs semantic_type")
            element = self.symbols_.typeName(semantic)
            if element == "byte" and args[0].type == "boolean[]":
                element = "boolean"
            if element == "void" or element.endswith("[]"):
                self.error("Expected array element type")
            base = self.cast(args[0], element + "[]")
            index = self.intValue(args[1])
            array = Expr("array", element, (base, index))
            if current_operation == "array_load":
                value = self.assign(array)
                self.result(statement, self.intValue(value) if element in NUMERIC else value)
            else:
                self.assign(self.declared(args[2], element), array)
        elif current_operation == "array_length":
            self.checkArity(statement, args, 1, True)

            if not args[0].type.endswith("[]"):
                self.error(
                    "array_length needs a precise array type; mixed Object/array slots are not supported yet"
                )
            self.finishNumeric(statement, self.assign(Expr("length", "int", args)))
        elif current_operation == "new_object":
            self.checkArity(statement, args, 0, True)
            data_type = self.symbols_.referenceClass(statement["reference"])
            self.result(statement, self.assign(Expr("new", data_type)))
        elif current_operation == "new_array":
            self.checkArity(statement, args, 1, True)
            data_type = self.symbols_.typeName(semantic) if semantic else None
            if not data_type or not data_type.endswith("[]"):
                self.error("new_array needs array semantic_type")
            self.result(statement, self.assign(Expr("new_array", data_type, (self.intValue(args[0]),))))
        elif current_operation == "call":
            mode = {
                "invokevirtual": "virtual",
                "invokespecial": "special",
                "invokestatic": "static",
                "invokeinterface": "interface",
            }.get(mode, mode)
            if mode not in ("virtual", "special", "static", "interface"):
                self.error(f"Unknown invocation mode {mode}")
            reference = self.symbols_.methodReference(statement["reference"], mode)
            receiver_count = 0 if reference.is_static else 1
            self.checkArity(
                statement, args, len(reference.params) + receiver_count, reference.returns != "void"
            )
            call_args = (() if reference.is_static else (self.cast(args[0], reference.owner),)) + tuple(
                self.declared(operand_value, declared_type)
                for operand_value, declared_type in zip(args[receiver_count:], reference.params)
            )
            invoke = Expr("invoke", reference.returns, call_args, method=reference, mode=mode)
            if reference.returns == "void":
                self.emit("invoke", right=invoke)
            else:
                value = self.assign(invoke)
                self.result(statement, self.intValue(value) if reference.returns in NUMERIC else value)
        else:
            self.error(f"Unsupported operation: {current_operation!r}")

    def prepareParameters(self):
        for block in self.source_["blocks"]:
            for index, parameter in enumerate(block["parameters"]):
                stack_kind = stackKind(parameter["type"])
                name = f"b{block['id']}_p{index}"
                data_type = (
                    self.value_reference_types_.get((block["id"], parameter["name"]), "java.lang.Object")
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
                    self.operand(edge_argument), self.fresh("edge", self.operand(edge_argument).type)
                )
                for edge_argument in edge["arguments"]
            ]
            for parameter, value in zip(parameters, sources):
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
        from .reference_types import inferReferenceTypes
        from .source_validation import validateSource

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
                self.lowerStatement(statement)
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
                default_target=resolve(unit.default_target) if unit.default_target is not None else None,
            )
            for unit in self.units_
        )
        traps = tuple(
            replace(declared_type, handler=resolve(declared_type.handler))
            for declared_type in self.traps_
        )
        result = Method(
            self.source_["name"],
            self.symbol_,
            tuple(
                Local(local_name, declared_type) for local_name, declared_type in self.locals_.items()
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


def backendFeatures(units, traps):
    features = {"unit_label_targets"}
    for unit in units:
        if unit.kind == "throw" or traps:
            features.add("ordered_exception_dispatch")
        for expression in (unit.left, unit.right):
            if not isinstance(expression, Expr):
                continue
            if expression.kind == "binary":
                features.add("int32_wraparound")
                if expression.operator in ("div", "rem", "ushr"):
                    features.add(
                        {
                            "div": "signed_division",
                            "rem": "java_remainder",
                            "ushr": "logical_right_shift",
                        }[expression.operator]
                    )
            elif expression.kind == "condition" and expression.operator not in ("eq", "ne"):
                features.add("signed_int_comparisons")
            elif expression.kind == "cast":
                features.add("primitive_casts" if expression.type in NUMERIC else "reference_casts")
            elif expression.kind in ("array", "new_array", "length"):
                features.add("java_array_semantics")
            elif expression.kind == "invoke":
                features.add("java_calls_and_api_models")
    return tuple(sorted(features))


def makeBlocks(units, traps):
    leaders = {0}
    terminal = {"goto", "if", "switch", "return", "return_void", "throw"}
    for unit in units:
        if unit.target is not None:
            leaders.add(unit.target)
        if unit.default_target is not None:
            leaders.add(unit.default_target)
        leaders.update(trap for _, trap in unit.cases)
        if unit.kind in terminal and unit.label + 1 < len(units):
            leaders.add(unit.label + 1)
    leaders.update(trap.handler for trap in traps)
    leaders = sorted(leaders)
    ranges = [tuple(range(start, end)) for start, end in zip(leaders, leaders[1:] + [len(units)])]
    owner = {label: index for index, labels in enumerate(ranges) for label in labels}
    result = []
    for index, labels in enumerate(ranges):
        last = units[labels[-1]]
        succ = []
        if last.kind in ("goto", "if"):
            succ.append(owner[last.target])
        if last.kind == "switch":
            succ.extend(owner[trap] for _, trap in last.cases)
            succ.append(owner[last.default_target])
        if last.kind not in ("goto", "switch", "return", "return_void", "throw"):
            if labels[-1] + 1 >= len(units):
                raise LoweringError("Method falls off its last unit")
            succ.append(owner[labels[-1] + 1])
        exceptional = [
            owner[trap.handler]
            for trap in sorted(traps, key=lambda trap: trap.priority)
            if trap.begin <= labels[-1] and trap.end > labels[0]
        ]
        result.append(
            Block(
                index, labels[0], labels, tuple(dict.fromkeys(succ)), tuple(dict.fromkeys(exceptional))
            )
        )
    return tuple(result)
