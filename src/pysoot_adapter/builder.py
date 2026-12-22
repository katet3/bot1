from __future__ import annotations

from src.soot_ir import Expr, Program, Value
from src.soot_ir.analysis import backendFeatures

from .backend import loadBackend
from .errors import AdapterError
from .metadata import ProgramMetadata
from .model import AdaptedProgram, MethodDetails


class PySootAdapter:
    def build(self, program: Program, metadata: ProgramMetadata) -> AdaptedProgram:
        return ProgramBuilder(program, metadata).build()


class ProgramBuilder:
    def __init__(self, program, metadata):
        if not isinstance(program, Program) or not isinstance(metadata, ProgramMetadata):
            raise AdapterError("Expected src.soot_ir.Program and ProgramMetadata")
        if program.schema != "cap2soot.soot_ir.program/1":
            raise AdapterError(f"Unsupported program schema {program.schema}")
        self.program_, self.metadata_ = program, metadata
        self.backend_ = loadBackend()
        self.classes_, self.declarations_, self.aliases_, self.fields_ = {}, {}, {}, {}
        self.external_methods_, self.external_fields_ = {}, {}
        self.checked_types_ = set()
        self.unresolved_ = set(program.unresolved_symbols) | set(metadata.unresolved_symbols)
        self.current_ = ""
        for cls in metadata.classes:
            if cls.name in self.classes_:
                raise AdapterError(f"Duplicate class {cls.name}")
            self.classes_[cls.name] = cls
            field_names = set()
            for field in cls.fields:
                if field.key in self.fields_ or field.name in field_names:
                    raise AdapterError(f"Duplicate field in {cls.name}: {field.name}")
                field_names.add(field.name)
                self.fields_[field.key] = (cls.name, field)
            signatures = set()
            for method in cls.methods:
                signature = (method.name, method.params)
                if method.key in self.declarations_ or signature in signatures:
                    raise AdapterError(f"Duplicate method in {cls.name}: {method.key}")
                if "CONSTRUCTOR" in method.attrs and (
                    method.name != "<init>"
                    or method.returns != "void"
                    or {"STATIC", "ABSTRACT"}.intersection(method.attrs)
                ):
                    raise AdapterError(f"Invalid constructor declaration {method.key}")
                if method.name == "<clinit>" and (
                    "STATIC" not in method.attrs
                    or method.params
                    or method.returns != "void"
                    or {"ABSTRACT", "NATIVE", "CONSTRUCTOR"}.intersection(method.attrs)
                ):
                    raise AdapterError(f"Invalid class initializer {method.key}")
                signatures.add(signature)
                self.declarations_[method.key] = (cls.name, method)
                for key in (method.key, *method.aliases):
                    if key in self.aliases_ and self.aliases_[key] != method.key:
                        raise AdapterError(f"Conflicting method alias {key}")
                    self.aliases_[key] = method.key
        if not self.classes_:
            raise AdapterError("Class declarations are required")
        self.unresolved_.difference_update(self.aliases_)

    def error(self, message):
        raise AdapterError(f"{self.current_}: {message}")

    def methodReference(self, reference, mode):
        key = self.aliases_.get(reference.key)
        if key is not None:
            owner, declaration = self.declarations_[key]
            if (reference.params, reference.returns, reference.is_static) != (
                declaration.params,
                declaration.returns,
                "STATIC" in declaration.attrs,
            ):
                self.error(f"Internal call signature disagrees with {key}")
            name = declaration.name
        else:
            if reference.owner in self.classes_:
                self.error(f"Missing internal method declaration/binding: {reference.key}")
            owner, name = reference.owner, reference.name
            previous = self.external_methods_.setdefault(reference.key, reference)
            if previous != reference:
                self.error(f"Conflicting external method {reference.key}")
            if not reference.resolved:
                self.unresolved_.add(reference.key)
        if name == "<clinit>":
            self.error("Class initializers cannot be called directly")
        if (mode == "static") != reference.is_static or (name == "<init>" and mode != "special"):
            self.error(f"Invalid invocation mode for {reference.signature}")
        return owner, name

    def fieldReference(self, reference):
        declaration = self.fields_.get(reference.key)
        if declaration is not None:
            owner, field = declaration
            if (reference.owner, reference.type, reference.is_static) != (
                owner,
                field.type,
                "STATIC" in field.attrs,
            ):
                self.error(f"Field descriptor disagreement for {reference.key}")
            return field.name, owner
        if reference.owner in self.classes_:
            self.error(f"Missing internal field declaration/binding: {reference.key}")
        previous = self.external_fields_.setdefault(reference.key, reference)
        if previous != reference:
            self.error(f"Conflicting external field {reference.key}")
        if not reference.resolved:
            self.unresolved_.add(reference.key)
        return reference.name, reference.owner

    def value(self, value, local_variables):
        backend = self.backend_
        if isinstance(value, Value):
            if value.kind == "local":
                return local_variables[value.name]
            if value.kind == "constant":
                if value.value is None:
                    if value.type in {"int", "short", "byte", "boolean", "void"}:
                        self.error("Null constant has a primitive type")
                    return backend.SootNullConstant(value.type)
                if type(value.value) is not int or value.type not in {
                    "int",
                    "short",
                    "byte",
                    "boolean",
                }:
                    self.error("Unsupported constant")
                return backend.SootIntConstant(value.type, value.value)
            if value.kind == "this":
                if self.source_.symbol.is_static or value.type != self.source_.symbol.owner:
                    self.error("Invalid @this identity")
                return backend.SootThisRef(value.type)
            if value.kind == "parameter":
                params = self.source_.symbol.params
                if (
                    type(value.index) is not int
                    or not 0 <= value.index < len(params)
                    or value.type != params[value.index]
                ):
                    self.error("Invalid @parameter identity")
                return backend.SootParamRef(value.type, value.index)
            if value.kind == "caught_exception":
                return backend.SootCaughtExceptionRef(value.type)
            self.error(f"Unsupported value {value.kind}")
        if not isinstance(value, Expr):
            self.error("Expected expression or value")
        args = tuple(self.value(item, local_variables) for item in value.operands)
        kind = value.kind
        expected = {
            "binary": 2,
            "condition": 2,
            "unary": 1,
            "cast": 1,
            "instanceof": 1,
            "length": 1,
            "array": 2,
            "new": 0,
            "new_array": 1,
        }
        if kind in expected and len(args) != expected[kind]:
            self.error(f"Invalid {kind} expression arity")
        if kind == "binary":
            if value.operator not in {
                "add",
                "sub",
                "mul",
                "div",
                "rem",
                "and",
                "or",
                "xor",
                "shl",
                "shr",
                "ushr",
            }:
                self.error(f"Unsupported binary operation {value.operator}")
            return backend.SootBinopExpr(value.type, value.operator, *args)
        if kind == "condition":
            if value.operator not in {"eq", "ne", "lt", "le", "gt", "ge"}:
                self.error(f"Unsupported condition {value.operator}")
            return backend.SootConditionExpr(value.type, value.operator, *args)
        if kind == "unary":
            if value.operator != "neg":
                self.error(f"Unsupported unary operation {value.operator}")
            return backend.SootUnopExpr(value.type, value.operator, args[0])
        if kind == "instanceof":
            self.checked_types_.add(value.check_type)
            return backend.SootInstanceOfExpr(value.type, value.check_type, args[0])
        if kind == "cast":
            return backend.SootCastExpr(value.type, value.type, args[0])
        if kind == "length":
            return backend.SootLengthExpr(value.type, args[0])
        if kind == "array":
            return backend.SootArrayRef(value.type, *args)
        if kind == "new":
            return backend.SootNewExpr(value.type, value.type)
        if kind == "new_array":
            if not value.type.endswith("[]"):
                self.error("new_array requires an array type")
            return backend.SootNewArrayExpr(value.type, value.type[:-2], args[0])
        if kind == "field":
            reference = self.fieldReference(value.field)
            return (
                backend.SootStaticFieldRef(value.type, reference)
                if value.field.is_static
                else backend.SootInstanceFieldRef(value.type, args[0], reference)
            )
        if kind == "invoke":
            owner, name = self.methodReference(value.method, value.mode)
            invoke_classes = {
                "static": backend.SootStaticInvokeExpr,
                "virtual": backend.SootVirtualInvokeExpr,
                "special": backend.SootSpecialInvokeExpr,
                "interface": backend.SootInterfaceInvokeExpr,
            }
            receiver = {} if value.mode == "static" else {"base": args[0]}
            actual_args = args if value.mode == "static" else args[1:]
            return invoke_classes[value.mode](
                type=value.type,
                class_name=owner,
                method_name=name,
                method_params=value.method.params,
                args=actual_args,
                **receiver,
            )
        self.error(f"Unsupported expression {kind}")

    def statement(self, unit, local_variables):
        backend = self.backend_

        common = {"label": unit.label, "offset": unit.offset if unit.offset is not None else -1}
        right_operand = self.value(unit.right, local_variables) if unit.right is not None else None
        if unit.kind in {"assign", "identity"}:
            cls = backend.AssignStmt if unit.kind == "assign" else backend.IdentityStmt
            return cls(
                **common, left_op=self.value(unit.left, local_variables), right_op=right_operand
            )
        if unit.kind == "if":
            return backend.IfStmt(**common, condition=right_operand, target=unit.target)
        if unit.kind == "goto":
            return backend.GotoStmt(**common, target=unit.target)
        if unit.kind == "switch":
            cases = dict(unit.cases)
            if len(cases) != len(unit.cases):
                self.error(f"Duplicate switch key at Unit {unit.label}")
            return backend.LookupSwitchStmt(
                **common,
                key=right_operand,
                lookup_values_and_targets=backend.frozendict(cases),
                default_target=unit.default_target,
            )
        if unit.kind == "invoke":
            return backend.InvokeStmt(**common, invoke_expr=right_operand)
        if unit.kind == "return":
            return backend.ReturnStmt(**common, value=right_operand)
        if unit.kind == "return_void":
            return backend.ReturnVoidStmt(**common)
        if unit.kind == "throw":
            return backend.ThrowStmt(**common, obj=right_operand)
        self.error(f"Unsupported statement {unit.kind}")

    def convertMethod(self, source, owner, declaration):
        backend = self.backend_
        self.current_ = source.source_name
        self.source_ = source
        if source.schema != "cap2soot.soot_ir.method/1":
            self.error(f"Unsupported method schema {source.schema}")
        source.validate()
        if "ABSTRACT" in declaration.attrs:
            self.error("Abstract method must not have a body")
        if (
            source.symbol.owner,
            source.symbol.params,
            source.symbol.returns,
            source.symbol.is_static,
        ) != (owner, declaration.params, declaration.returns, "STATIC" in declaration.attrs):
            self.error("Method body disagrees with CAP declaration")
        local_variables = {
            item.name: backend.SootLocal(item.type, item.name) for item in source.locals
        }
        statements = tuple(self.statement(unit, local_variables) for unit in source.units)
        blocks = tuple(
            backend.SootBlock(
                block.label, tuple(statements[index] for index in block.unit_labels), block.index
            )
            for block in source.blocks
        )
        cfg, exceptional_predecessors = {}, {block: [] for block in blocks}
        for block in source.blocks:
            successors = tuple(dict.fromkeys((*block.successors, *block.exceptional_successors)))
            if successors:
                cfg[blocks[block.index]] = tuple(blocks[index] for index in successors)
            for target in block.exceptional_successors:
                exceptional_predecessors[blocks[target]].append(blocks[block.index])
        method = backend.SootMethod(
            owner,
            declaration.name,
            declaration.returns,
            declaration.attrs,
            declaration.exceptions,
            blocks,
            declaration.params,
            backend.frozendict(cfg),
            backend.frozendict(
                {
                    identifier: tuple(item)
                    for identifier, item in exceptional_predecessors.items()
                    if item
                }
            ),
        )
        details = MethodDetails(
            source.source_name,
            source.locals,
            source.traps,
            source.source_map,
            tuple(
                (u.label, u.offset, u.source_block, u.source_statement, u.handlers)
                for u in source.units
            ),
            tuple((source_block.index, source_block.successors) for source_block in source.blocks),
            tuple(
                sorted(
                    set(source.required_backend_features)
                    | set(backendFeatures(source.units, source.traps))
                )
            ),
            source.warnings,
        )
        return method, details

    def build(self):
        backend = self.backend_
        methods, details = {}, {}
        for source in self.program_.methods:
            key = source.symbol.key
            if key in methods or key not in self.declarations_:
                raise AdapterError(f"Missing or duplicate method declaration: {key}")
            methods[key], details[key] = self.convertMethod(source, *self.declarations_[key])
        for key, (owner, decl) in self.declarations_.items():
            if key in methods:
                continue
            if "ABSTRACT" not in decl.attrs:
                raise AdapterError(f"Concrete method body missing: {key}")
            methods[key] = backend.SootMethod(
                owner,
                decl.name,
                decl.returns,
                decl.attrs,
                decl.exceptions,
                (),
                decl.params,
                backend.frozendict(),
                backend.frozendict(),
            )
            details[key] = MethodDetails(key, (), (), (), (), (), (), ())
        for applet in self.metadata_.applets:
            method = methods.get(applet.install_method_key)
            if method is None or "STATIC" not in method.attrs:
                raise AdapterError(
                    f"Missing/static install method expected for applet {applet.aid}"
                )
        classes = {
            class_info.name: backend.SootClass(
                class_info.name,
                class_info.super_class,
                class_info.interfaces,
                class_info.attrs,
                tuple(methods[declaration.key] for declaration in class_info.methods),
                backend.frozendict(
                    {
                        field_info.name: (field_info.attrs, field_info.type)
                        for field_info in class_info.fields
                    }
                ),
            )
            for class_info in self.metadata_.classes
        }
        referenced_types = set(self.checked_types_)
        for class_info in self.metadata_.classes:
            referenced_types.update(
                (
                    class_info.super_class,
                    *class_info.interfaces,
                    *(field_info.type for field_info in class_info.fields),
                )
            )
        for current_method in methods.values():
            referenced_types.update(
                (
                    current_method.class_name,
                    current_method.ret,
                    *current_method.params,
                    *current_method.exceptions,
                )
            )
        for declaration in details.values():
            referenced_types.update(item.type for item in declaration.locals)
            referenced_types.update(
                referenced_type.exception_type for referenced_type in declaration.traps
            )
        for reference in self.external_methods_.values():
            referenced_types.update((reference.owner, reference.returns, *reference.params))
        for reference in self.external_fields_.values():
            referenced_types.update((reference.owner, reference.type))
        referenced_types = {
            referenced_type.removesuffix("[]") for referenced_type in referenced_types
        }
        external_classes = (
            referenced_types
            - set(classes)
            - {"", "void", "boolean", "byte", "short", "int", "null"}
        )
        return AdaptedProgram(
            backend.frozendict(classes),
            backend.frozendict(methods),
            backend.frozendict(details),
            self.metadata_,
            tuple(
                self.external_methods_[identifier] for identifier in sorted(self.external_methods_)
            ),
            tuple(
                self.external_fields_[identifier] for identifier in sorted(self.external_fields_)
            ),
            tuple(sorted(external_classes)),
            tuple(sorted(self.unresolved_)),
            backend.version,
            backend.target_revision,
        )
