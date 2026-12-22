from dataclasses import dataclass, replace
from uuid import uuid4

from angr import claripy
from angr.errors import SimMergeError
from angr.state_plugins import SimStatePlugin
from archinfo.arch_soot import SootNullConstant

from ..errors import HeapError
from .schema import PRIMITIVES, isReferenceType, isValueType


@dataclass(frozen=True)
class HeapReference:
    allocation_id: str
    type: str


@dataclass(frozen=True)
class HeapArray:
    element_type: str
    values: tuple


@dataclass(frozen=True)
class HeapSnapshot:
    fields: tuple
    static_fields: tuple
    arrays: tuple
    initializers: tuple

    def withNonAtomicWrite(self, allocation_id, offset, values):
        arrays = dict(self.arrays)
        if allocation_id not in arrays:
            return self
        previous = arrays[allocation_id]
        updated = previous.values[:offset] + values + previous.values[offset + len(values) :]
        arrays[allocation_id] = HeapArray(previous.element_type, updated)
        return replace(self, arrays=tuple(arrays.items()))


class CAPHeap(SimStatePlugin):
    def __init__(self, schema, max_array_length=4096):
        super().__init__()
        self.schema_ = schema
        self.max_array_length_ = max_array_length
        self.references_ = {}
        self.runtime_exceptions_ = {}
        self.fields_ = {}
        self.static_fields_ = {}
        self.static_image_loaded_ = False
        self.initializers_ = {}
        self.arrays_ = {}

    @SimStatePlugin.memo
    def copy(self, memo):
        result = CAPHeap(self.schema_, self.max_array_length_)
        result.references_ = self.references_.copy()
        result.runtime_exceptions_ = self.runtime_exceptions_.copy()
        result.fields_ = self.fields_.copy()
        result.static_fields_ = self.static_fields_.copy()
        result.static_image_loaded_ = self.static_image_loaded_
        result.initializers_ = self.initializers_.copy()
        result.arrays_ = self.arrays_.copy()
        return result

    def merge(self, others, merge_conditions, common_ancestor=None):
        raise SimMergeError("CAP heap merging is not implemented; keep paths separate")

    def widen(self, others):
        raise SimMergeError("CAP heap widening is not implemented; keep paths separate")

    def _require(self, condition, code, message):
        if self.state.solver.satisfiable(extra_constraints=[~condition]):
            raise HeapError(code, message, condition=~condition)

    @staticmethod
    def default(data_type):
        if data_type in PRIMITIVES:
            return claripy.BVV(0, 32)
        if isReferenceType(data_type):
            return SootNullConstant()
        raise HeapError("value_type", f"Unsupported type {data_type}")

    def validateReference(self, reference, expected=None, *, nullable=True):
        if isinstance(reference, SootNullConstant):
            if nullable:
                return reference
            raise HeapError("null_reference", "Null dereference (java.lang.NullPointerException)")
        if (
            not isinstance(reference, HeapReference)
            or self.references_.get(reference.allocation_id) != reference
        ):
            raise HeapError(
                "foreign_reference", "Reference was not allocated in this state's CAP heap"
            )
        if expected is not None and not self.schema_.assignable(reference.type, expected):
            raise HeapError("reference_type", f"Cannot use {reference.type} as {expected}")
        return reference

    def normalize(self, value, data_type):
        """Normalize storage to the declared width, then extend to Soot int32."""
        if isReferenceType(data_type):
            return self.validateReference(SootNullConstant() if value is None else value, data_type)
        if data_type not in PRIMITIVES:
            raise HeapError("value_type", f"Unsupported storage type {data_type}")
        if isinstance(value, int):
            if not -(1 << 31) <= value < (1 << 32):
                raise HeapError("value_width", "Primitive storage requires at most 32 bits")
            value = claripy.BVV(value & 0xFFFFFFFF, 32)
        if not isinstance(value, claripy.ast.BV) or value.size() not in {1, 8, 16, 32}:
            raise HeapError("value_width", f"Expected a 1/8/16/32-bit value for {data_type}")
        if value.size() < 32:
            value = (
                value.zero_extend(32 - value.size())
                if data_type == "boolean"
                else value.sign_extend(32 - value.size())
            )
        if data_type == "boolean":
            self._require(
                (value == 0) | (value == 1), "boolean_value", "Boolean storage accepts only 0 or 1"
            )
        bits = PRIMITIVES[data_type]
        raw = value[bits - 1 : 0]
        if bits == 32:
            return raw
        return raw.zero_extend(32 - bits) if data_type == "boolean" else raw.sign_extend(32 - bits)

    def newObject(self, class_name):
        self._checkAllocation()
        return self._owned(self._allocateObject(class_name))

    def _owned(self, reference):
        if self.state.has_plugin("javacard"):
            card = self.state.javacard
            if card.owner_aid_ is not None:
                card.owners_[reference.allocation_id] = card.owner_aid_
        return reference

    def _requireAccess(self, reference):
        if self.state.has_plugin("javacard"):
            self.state.javacard.requireAccess(reference)

    def runtimeException(self, class_name):
        """Возвращает временный объект среды исполнения, доступный и внутри транзакции."""
        if class_name not in self.runtime_exceptions_:
            self.schema_.exceptionHierarchy(class_name)
            self.runtime_exceptions_[class_name] = self._allocateObject(class_name)
        return self.runtime_exceptions_[class_name]

    def _allocateObject(self, class_name):
        fields = self.schema_.allocationFields(class_name)
        reference = HeapReference(uuid4().hex, class_name)
        self.references_[reference.allocation_id] = reference
        for owner, field in fields:
            self.fields_[(reference.allocation_id, owner, field.name)] = self.default(field.type)
        return reference

    def _fieldKey(self, reference, owner, name, data_type):
        self.validateReference(reference, owner, nullable=False)
        self._requireAccess(reference)
        self.schema_.field(owner, name, data_type)
        key = reference.allocation_id, owner, name
        if key not in self.fields_:
            raise HeapError("field_declaration", f"Object has no declared field {owner}.{name}")
        return key

    def readField(self, reference, owner, name, data_type):
        return self.fields_[self._fieldKey(reference, owner, name, data_type)]

    def writeField(self, reference, owner, name, data_type, value):
        key = self._fieldKey(reference, owner, name, data_type)
        self._checkStoredReference(value)
        normalized = self.normalize(value, data_type)
        if self.state.has_plugin("javacard"):
            self.state.javacard.reserveField(key, data_type)
        self.fields_[key] = normalized

    def initializeStaticFields(self):
        """Загружает образ StaticField.cap один раз на экземпляр памяти."""
        if not self.static_image_loaded_:
            self.initializeContext()
            self.static_image_loaded_ = True

    def contextKey(self, key):
        if self.state.has_plugin("javacard"):
            card = self.state.javacard
            if card.isolate_instances_ and card.owner_aid_ is not None:
                return card.owner_aid_, key
        return key

    def initializeContext(self):
        for cls in self.schema_.classes_.values():
            for field in cls.fields:
                if "STATIC" not in field.attrs or field.offset is None:
                    continue
                value = field.initial_value
                if isinstance(value, tuple):
                    array = self.newArray(field.type[:-2], len(value))
                    self.writeSlice(array, 0, value)
                    value = array
                elif value is None:
                    value = self.default(field.type)
                key = self.contextKey((cls.name, field.name))
                self.static_fields_[key] = self.normalize(value, field.type)

    def readStaticField(self, owner, name, data_type):
        self.schema_.staticField(owner, name, data_type)
        return self.static_fields_[self.contextKey((owner, name))]

    def writeStaticField(self, owner, name, data_type, value):
        self.schema_.staticField(owner, name, data_type)
        self._checkStoredReference(value)
        key = self.contextKey((owner, name))
        normalized = self.normalize(value, data_type)
        if self.state.has_plugin("javacard"):
            self.state.javacard.reserveField(key, data_type)
        self.static_fields_[key] = normalized

    def _checkAllocation(self):
        if self.state.has_plugin("javacard") and self.state.javacard.transaction_ is not None:
            raise HeapError(
                "transaction_allocation",
                "Allocation inside a transaction is outside this API profile",
            )

    def _checkStoredReference(self, value):
        if isinstance(value, HeapReference) and self.runtime_exceptions_.get(value.type) == value:
            raise HeapError("temporary_reference", "Cannot persist a runtime-owned exception")
        if (
            self.state.has_plugin("javacard")
            and isinstance(value, HeapReference)
            and value.allocation_id in self.state.javacard.global_references_
        ):
            raise HeapError(
                "global_reference",
                "APDU/global buffer references cannot be stored in fields or arrays",
            )

    @staticmethod
    def _int32(value):
        if isinstance(value, int):
            if not -(1 << 31) <= value < (1 << 31):
                raise HeapError("integer_width", "Array size/index is outside signed int32")
            return claripy.BVV(value & 0xFFFFFFFF, 32)
        if isinstance(value, claripy.ast.BV) and value.size() == 32:
            return value
        raise HeapError("integer_width", "Array size/index must be int32")

    def newArray(self, element_type, length):
        self._checkAllocation()
        if not isValueType(element_type):
            raise HeapError("array_type", f"Unsupported element type {element_type}")
        size = self._int32(length)
        self._require(
            size.SGE(0), "negative_array_size", "Possible java.lang.NegativeArraySizeException"
        )
        sizes = self.state.solver.eval_upto(size, 2)
        if len(sizes) != 1:
            raise HeapError(
                "symbolic_array_size", "Array allocation needs a uniquely determined length"
            )
        count = sizes[0]
        if count > self.max_array_length_:
            raise HeapError(
                "array_resource_limit",
                f"Array length {count} exceeds analysis limit {self.max_array_length_}; no truncation performed",
            )
        reference = HeapReference(uuid4().hex, element_type + "[]")
        self.references_[reference.allocation_id] = reference
        self.arrays_[reference.allocation_id] = HeapArray(
            element_type, (self.default(element_type),) * count
        )
        return self._owned(reference)

    def _array(self, reference):
        self.validateReference(reference, nullable=False)
        self._requireAccess(reference)
        array = self.arrays_.get(reference.allocation_id)
        if array is None:
            raise HeapError("array_type", f"{reference.type} is not an allocated array")
        return array

    def arrayLength(self, reference):
        return claripy.BVV(len(self._array(reference).values), 32)

    def _index(self, array, index):
        index = self._int32(index)
        valid = index.SGE(0) & index.SLT(len(array.values))
        self._require(
            valid,
            "array_bounds",
            "Possible java.lang.ArrayIndexOutOfBoundsException",
        )
        return index

    def readArray(self, reference, index):
        array = self._array(reference)
        index = self._index(array, index)
        if not index.symbolic:
            return array.values[index.concrete_value]
        if array.element_type not in PRIMITIVES:
            indices = self.state.solver.eval_upto(index, 2)
            if len(indices) != 1:
                raise HeapError(
                    "symbolic_reference_index",
                    "Reference array access requires a uniquely determined index",
                )
            return array.values[indices[0]]
        result = array.values[-1]
        for position in reversed(range(len(array.values) - 1)):
            result = claripy.If(index == position, array.values[position], result)
        return result

    def _reserveArray(self, reference, positions):
        if self.state.has_plugin("javacard"):
            identifier = reference.allocation_id
            self.state.javacard.reserveArray(
                identifier, positions, self.arrays_[identifier].element_type
            )

    def writeArray(self, reference, index, value):
        array = self._array(reference)
        index = self._index(array, index)
        self._checkStoredReference(value)
        try:
            value = self.normalize(value, array.element_type)
        except HeapError as exc:
            if exc.code == "reference_type":
                raise HeapError("array_store", f"java.lang.ArrayStoreException: {exc}") from exc
            raise
        if not index.symbolic:
            position = index.concrete_value
            values = array.values[:position] + (value,) + array.values[position + 1 :]
        elif array.element_type not in PRIMITIVES:
            indices = self.state.solver.eval_upto(index, 2)
            if len(indices) != 1:
                raise HeapError(
                    "symbolic_reference_index",
                    "Reference array access requires a uniquely determined index",
                )
            values = list(array.values)
            values[indices[0]] = value
            values = tuple(values)
        else:
            values = tuple(
                claripy.If(index == position, value, old)
                for position, old in enumerate(array.values)
            )
        self._reserveArray(reference, (index if index.symbolic else index.concrete_value,))
        self.arrays_[reference.allocation_id] = HeapArray(array.element_type, values)

    def readSlice(self, reference, offset, length):
        array = self._array(reference)
        if (
            type(offset) is not int
            or type(length) is not int
            or offset < 0
            or length < 0
            or offset + length > len(array.values)
        ):
            raise HeapError("array_bounds", "Invalid concrete array range")
        return array.values[offset : offset + length]

    def writeSlice(self, reference, offset, values, *, atomic=True):
        array = self._array(reference)
        values = tuple(values)
        self.readSlice(reference, offset, len(values))
        for value in values:
            self._checkStoredReference(value)
        normalized = tuple(self.normalize(item, array.element_type) for item in values)
        if atomic:
            self._reserveArray(reference, range(offset, offset + len(values)))
        self.arrays_[reference.allocation_id] = HeapArray(
            array.element_type,
            array.values[:offset] + normalized + array.values[offset + len(values) :],
        )

        if not atomic and self.state.has_plugin("javacard"):
            card = self.state.javacard
            if card.transaction_ is not None:
                card.transaction_ = card.transaction_.withNonAtomicWrite(
                    reference.allocation_id, offset, normalized
                )

    def clearArray(self, reference):
        array = self._array(reference)
        values = (self.default(array.element_type),) * len(array.values)
        self.arrays_[reference.allocation_id] = HeapArray(array.element_type, values)

    def transactionSnapshot(self, transient_arrays):
        return HeapSnapshot(
            tuple(self.fields_.items()),
            tuple(self.static_fields_.items()),
            tuple(
                (allocation_id, item)
                for allocation_id, item in self.arrays_.items()
                if allocation_id not in transient_arrays
            ),
            tuple(self.initializers_.items()),
        )

    def restoreTransaction(self, snapshot):
        self.fields_ = dict(snapshot.fields)
        self.static_fields_ = dict(snapshot.static_fields)
        self.arrays_.update(snapshot.arrays)
        self.initializers_ = dict(snapshot.initializers)

    def _checkTypeAccess(self, value, data_type):
        self.validateReference(value)
        if isinstance(value, SootNullConstant) or not self.state.has_plugin("javacard"):
            return
        if not self.state.javacard.foreign(value):
            return
        target = self.schema_.classes_.get(data_type)
        if (
            target is None
            or "INTERFACE" not in target.attrs
            or not self.schema_.assignable(data_type, "javacard.framework.Shareable")
        ):
            raise HeapError("context_access", f"Cannot inspect foreign type {data_type}")

    def isInstance(self, value, data_type):
        self._checkTypeAccess(value, data_type)
        return not isinstance(value, SootNullConstant) and self.schema_.assignable(
            value.type, data_type
        )

    def castReference(self, value, data_type):
        self._checkTypeAccess(value, data_type)
        if isinstance(value, SootNullConstant):
            return value
        if not self.schema_.assignable(value.type, data_type):
            raise HeapError(
                "class_cast", f"java.lang.ClassCastException: {value.type} to {data_type}"
            )
        return value
