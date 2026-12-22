from dataclasses import asdict, dataclass

from ..errors import LoaderError


@dataclass(frozen=True)
class SourceLocation:
    method_key: str
    block_index: int
    statement_index: int
    unit_label: int
    cap_offset: int | None
    source_block: int | None
    source_statement: str | None
    handlers: tuple[int, ...]

    def toDict(self):
        return asdict(self)


class MethodIndex:
    def __init__(self, program, arch):
        self.program_ = program
        self.arch_ = arch
        self.descriptors_ = {}
        self.by_signature_ = {}
        self.locations_ = {}
        self.by_label_ = {}
        self.by_offset_ = {}
        self.traps_ = {}
        for key, method in program.methods.items():
            self._indexMethod(key, method)

    def _indexMethod(self, key, method):
        signature = (method.class_name, method.name, tuple(method.params))
        if signature in self.by_signature_:
            raise LoaderError(f"angr cannot distinguish duplicate method signature: {signature}")
        self.by_signature_[signature] = key
        self.descriptors_[key] = self.arch_.SootMethodDescriptor.from_soot_method(method)
        cls = self.program_.classes.get(method.class_name)
        if cls is None or method not in cls.methods:
            raise LoaderError(f"Method {key} is not declared in class {method.class_name}")
        details = self.program_.details[key]
        self.traps_[key] = tuple(sorted(details.traps, key=lambda trap: trap.priority))
        self._indexLocations(key, method, details)
        self._checkTargets(key, method)

    def _indexLocations(self, key, method, details):
        origins = {row[0]: row[1:] for row in details.unit_origins}
        seen = set()
        for block_index, block in enumerate(method.blocks):
            if (
                block.idx != block_index
                or not block.statements
                or block.label != block.statements[0].label
            ):
                raise LoaderError(f"Invalid block numbering or empty block in {key}")
            for statement_index, statement in enumerate(block.statements):
                if statement.label in seen or statement.label not in origins:
                    raise LoaderError(
                        f"Duplicate label or missing source location: {key}, label {statement.label}"
                    )
                seen.add(statement.label)
                offset, source_block, source_statement, handlers = origins[statement.label]
                location = SourceLocation(
                    key,
                    block_index,
                    statement_index,
                    statement.label,
                    offset,
                    source_block,
                    source_statement,
                    handlers,
                )
                self.locations_[key, block_index, statement_index] = location
                self.by_label_[key, statement.label] = location
                if offset is not None:
                    self.by_offset_.setdefault((key, offset), []).append(location)

    @staticmethod
    def _checkTargets(key, method):
        for block in method.blocks:
            for statement in block.statements:
                targets = []
                if type(statement).__name__ in {"IfStmt", "GotoStmt"}:
                    targets.append(statement.target)
                elif type(statement).__name__ == "LookupSwitchStmt":
                    targets.extend(statement.lookup_values_and_targets.values())
                    targets.append(statement.default_target)
                if any(target not in method.block_by_label for target in targets):
                    raise LoaderError(f"Jump target is not a block label in {key}")

    def findHandler(self, source, exception_types):
        """Ищет первый подходящий catch для точной метки инструкции в текущем методе."""
        for trap in self.traps_[source.method_key]:
            if not trap.begin <= source.unit_label < trap.end:
                continue
            if trap.exception_type in exception_types:
                return self.atLabel(source.method_key, trap.handler)
            if trap.stop_bit:
                break
        return None

    def method(self, key):
        try:
            return self.program_.methods[key]
        except KeyError as exc:
            raise LoaderError(f"Unknown CAP method key: {key}") from exc

    def keyForDescriptor(self, descriptor):
        signature = (descriptor.class_name, descriptor.name, tuple(descriptor.params))
        try:
            return self.by_signature_[signature]
        except KeyError as exc:
            raise LoaderError(f"Method is not loaded: {descriptor}") from exc

    def entry(self, key):
        method = self.method(key)
        if not method.blocks or {"ABSTRACT", "NATIVE"}.intersection(method.attrs):
            raise LoaderError(f"Method has no executable body: {key}")
        return self.arch_.SootAddressDescriptor(self.descriptors_[key], 0, 0)

    def address(self, location):
        return self.arch_.SootAddressDescriptor(
            self.descriptors_[location.method_key], location.block_index, location.statement_index
        )

    def atLabel(self, key, label):
        self.method(key)
        try:
            return self.address(self.by_label_[key, label])
        except KeyError as exc:
            raise LoaderError(f"No Unit label {label} in {key}") from exc

    def atOffset(self, key, offset):
        self.method(key)
        return tuple(self.address(location) for location in self.by_offset_.get((key, offset), ()))

    def source(self, address):
        if not isinstance(address, self.arch_.SootAddressDescriptor) or isinstance(
            address, self.arch_.SootAddressTerminator
        ):
            raise LoaderError(f"Not a method instruction address: {address}")
        key = self.keyForDescriptor(address.method)
        try:
            return self.locations_[key, address.block_idx, address.stmt_idx]
        except KeyError as exc:
            raise LoaderError(f"Invalid Soot instruction address: {address}") from exc
