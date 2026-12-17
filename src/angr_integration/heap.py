from dataclasses import dataclass
from uuid import uuid4

from angr import claripy
from angr.errors import SimMergeError
from angr.state_plugins import SimStatePlugin
from archinfo.arch_soot import SootNullConstant

from .errors import HeapError
from .heap_types import PRIMITIVES, isReferenceType, isValueType


@dataclass(frozen=True)
class HeapReference:
    allocation_id: str
    type: str


@dataclass(frozen=True)
class HeapArray:
    element_type: str
    values: tuple


class CAPHeap(SimStatePlugin):
    def __init__(self, schema, max_array_length=4096):
        super().__init__()
        self.schema_ = schema
        self.max_array_length_ = max_array_length
        self.references_ = {}
        self.fields_ = {}
        self.arrays_ = {}

    @SimStatePlugin.memo
    def copy(self, memo):
        result = CAPHeap(self.schema_, self.max_array_length_)
        result.references_ = self.references_.copy()
        result.fields_ = self.fields_.copy()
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
            raise HeapError("foreign_reference", "Reference was not allocated in this state's CAP heap")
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
        fields = self.schema_.allocationFields(class_name)
        reference = HeapReference(uuid4().hex, class_name)
        self.references_[reference.allocation_id] = reference
        for owner, field in fields:
            self.fields_[(reference.allocation_id, owner, field.name)] = self.default(field.type)
        return reference

    def _fieldKey(self, reference, owner, name, data_type):
        self.validateReference(reference, owner, nullable=False)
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
        self.fields_[key] = self.normalize(value, data_type)

    def _checkAllocation(self):
        if self.state.has_plugin("javacard") and self.state.javacard.transaction_ is not None:
            raise HeapError(
                "transaction_allocation", "Allocation inside a transaction is outside this API profile"
            )

    def _checkStoredReference(self, value):
        if (
            self.state.has_plugin("javacard")
            and isinstance(value, HeapReference)
            and value.allocation_id in self.state.javacard.global_references_
        ):
            raise HeapError(
                "global_reference", "APDU/global buffer references cannot be stored in fields or arrays"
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
            raise HeapError("symbolic_array_size", "Array allocation needs a uniquely determined length")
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
        return reference

    def _array(self, reference):
        self.validateReference(reference, nullable=False)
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
            "Possible java.lang.ArrayIndexOutOfBoundsException; exception dispatch is not implemented",
        )
        return index

    def readArray(self, reference, index):
        array = self._array(reference)
        index = self._index(array, index)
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
        if array.element_type not in PRIMITIVES:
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
                claripy.If(index == position, value, old) for position, old in enumerate(array.values)
            )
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

    def writeSlice(self, reference, offset, values):
        array = self._array(reference)
        values = tuple(values)
        self.readSlice(reference, offset, len(values))
        for value in values:
            self._checkStoredReference(value)
        normalized = tuple(self.normalize(item, array.element_type) for item in values)
        self.arrays_[reference.allocation_id] = HeapArray(
            array.element_type, array.values[:offset] + normalized + array.values[offset + len(values) :]
        )

    def transactionSnapshot(self, transient_arrays):
        return (
            tuple(self.fields_.items()),
            tuple(
                (allocation_id, item)
                for allocation_id, item in self.arrays_.items()
                if allocation_id not in transient_arrays
            ),
        )

    def restoreTransaction(self, snapshot):
        fields, arrays = snapshot
        self.fields_ = dict(fields)
        self.arrays_.update(arrays)

    def castReference(self, value, data_type):
        self.validateReference(value)
        if isinstance(value, SootNullConstant):
            return value
        if not self.schema_.assignable(value.type, data_type):
            raise HeapError("class_cast", f"java.lang.ClassCastException: {value.type} to {data_type}")
        return value
