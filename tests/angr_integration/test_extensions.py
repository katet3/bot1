import tempfile
import unittest
from pathlib import Path

from angr import claripy
from archinfo.arch_soot import SootNullConstant

from src.angr_integration import HeapError
from src.angr_integration.javacard_api import JavaCardSession, byteValues
from src.angr_integration.javacard_api.extensions.math import BCDUtil, BigNumber, ParityBit
from src.angr_integration.javacard_api.extensions.string import StringException, StringUtil
from src.angr_integration.javacard_api.extensions.tlv import (
    BERTLV,
    ConstructedBERTLV,
    PrimitiveBERTLV,
    TLVException,
)
from src.angr_integration.javacard_api.extensions.util import ArrayLogic, UtilException
from src.pipeline import loadApplet
from tests.angr_integration.applet_fixture import capPath, checkCommand


class ExtensionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.loaded_ = loadApplet(capPath("extensions_test"))

    def setUp(self):
        self.card_ = JavaCardSession(self.loaded_)
        self.card_.install()
        self.state_ = self.card_.state_

    def array(self, data):
        heap = self.state_.cap_heap
        result = heap.newArray("byte", len(data))
        heap.writeSlice(result, 0, data)
        return result

    def read(self, array, count, offset=0):
        return byteValues(
            self.state_, self.state_.cap_heap.readSlice(array, offset, count), "result"
        )

    def test_symbolic_repack_and_misaligned_data(self):
        checkCommand(self.card_, 0x10, b"abc", status=0x6A01)
        data = claripy.BVS("data", 32)
        state = self.card_.transmit(0x10, data=data.chop(8)).uniqueState()
        self.assertIsNotNone(state)
        self.assertEqual(len(state.javacard.response_), 4)
        response = claripy.Concat(*(part[7:0] for part in state.javacard.response_))
        self.assertTrue(state.solver.satisfiable())
        self.assertFalse(
            state.solver.satisfiable(
                extra_constraints=[(state.javacard.status_ != 0x9000) | (response != data)]
            )
        )

    def test_repack_overlap_and_type_checks(self):
        data = self.array(b"abcd")
        self.assertEqual(ArrayLogic.arrayCopyRepack(self.state_, data, 0, 3, data, 1), 4)
        self.assertEqual(self.read(data, 4), b"aabc")
        shorts = self.state_.cap_heap.newArray("short", 2)
        with self.assertRaises(UtilException):
            ArrayLogic.arrayCompareGeneric(self.state_, data, 0, shorts, 0, 2)

    def test_symbolic_bcd_and_parity(self):
        symbol = claripy.BVS("octet", 8)
        data = self.array([symbol])
        valid = BCDUtil.isBCDFormat(self.state_, data, 0, 1)
        solver = self.state_.solver
        self.assertEqual(len(solver.eval_upto(symbol, 256, extra_constraints=[valid == 1])), 100)
        ParityBit.set(self.state_, data, 0, 1, 1)
        value = self.state_.cap_heap.readSlice(data, 0, 1)[0][7:0]
        self.assertFalse(solver.satisfiable(extra_constraints=[value[7:1] != symbol[7:1]]))
        self.assertTrue(all(item.bit_count() % 2 == 0 for item in solver.eval_upto(value, 256)))

    def test_bcd_roundtrip_and_leading_zero(self):
        source = self.array(bytes.fromhex("00012345"))
        output = self.array(bytes(4))
        self.assertEqual(BCDUtil.convertToHex(self.state_, source, 0, 4, output, 1), 2)
        self.assertEqual(self.read(output, 2, 1), bytes.fromhex("3039"))
        self.assertEqual(BCDUtil.convertToBCD(self.state_, output, 1, 2, output, 0), 3)
        self.assertEqual(self.read(output, 3), bytes.fromhex("012345"))

    def test_arithmetic_limits_and_rollback(self):
        state = self.state_
        number = state.cap_heap.newObject(BigNumber.class_name_)
        BigNumber.initialize(state, number, 1)
        data = self.array(bytes([20, 3, 7, 5]))
        BigNumber.setMaximum(state, number, data, 0, 1, BigNumber.FORMAT_HEX)
        BigNumber.init(state, number, data, 1, 1, BigNumber.FORMAT_HEX)
        with self.assertRaises(HeapError) as caught:
            BigNumber.multiply(state, number, data, 2, 1, BigNumber.FORMAT_HEX)
        self.assertEqual(caught.exception.code, "arithmetic_error")
        state.javacard.begin()
        BigNumber.multiply(state, number, data, 3, 1, BigNumber.FORMAT_HEX)
        BigNumber.toBytes(state, number, data, 0, 1, BigNumber.FORMAT_BCD)
        self.assertEqual(self.read(data, 1), b"\x15")
        state.javacard.abort()
        self.assertEqual(BigNumber.compareBytes(state, number, data, 1, 1, BigNumber.FORMAT_HEX), 0)

    def test_numeric_failures_preserve_accumulator(self):
        checkCommand(self.card_, 0x11, b"\x12", expected=b"\0\x0c")
        for data in (b"\xf0", b"\x99" * 3):
            checkCommand(self.card_, 0x11, data, status=0x6A80)
        checkCommand(self.card_, 0x11, b"\1", expected=b"\0\x0d")

    def test_nested_tlv_and_number_persist_together(self):
        checkCommand(self.card_, 0x11, b"\x20", expected=b"\0\x14")
        data = bytes.fromhex("E1075A0212345B01FE")
        checkCommand(self.card_, 0x12, data, expected=data)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            self.card_.saveState(path)
            restored = JavaCardSession(self.loaded_)
            restored.loadState(path)
        self.assertEqual(len(restored.state_.javacard.tlvs_), 3)
        checkCommand(restored, 0x11, b"\1", expected=b"\0\x15")

    def test_tlv_offsets_and_cycle_rejection(self):
        state = self.state_
        data = self.array(bytes.fromhex("FFE1065A01115A0122"))
        root = BERTLV.getInstance(state, data, 1, 8)
        first = ConstructedBERTLV.findOffset(state, data, 1, data, 3)
        self.assertEqual(first, 3)
        self.assertEqual(ConstructedBERTLV.findNextOffset(state, data, 1, first, data, 3), 6)
        with self.assertRaises(TLVException):
            ConstructedBERTLV.append(state, root, root)
        self.assertEqual(BERTLV.size(state, root), 8)
        child = ConstructedBERTLV.find(state, root, SootNullConstant())
        state.javacard.begin()
        PrimitiveBERTLV.appendValue(state, child, data, 0, 1)
        self.assertEqual(BERTLV.size(state, root), 9)
        state.javacard.abort()
        self.assertEqual(BERTLV.size(state, root), 8)

    def test_tlv_long_length_and_invalid_encodings(self):
        data = b"\x9f\x33\x81\x80" + bytes(128)
        for raw in (data[:-1], data + b"\0", b"\x5a\x80\0\0", b"\xe1\2\x5a\1", b"\x1f\x80"):
            self.assertFalse(BERTLV.verifyFormat(self.state_, self.array(raw), 0, len(raw)))
        self.assertTrue(BERTLV.verifyFormat(self.state_, self.array(data), 0, len(data)))

    def test_symbolic_tlv_payload_roundtrip(self):
        data = claripy.BVS("value", 8)
        state = self.card_.transmit(0x12, data=(0x5A, 1, data)).uniqueState()
        self.assertIsNotNone(state)
        self.assertFalse(
            state.solver.satisfiable(extra_constraints=[state.javacard.response_[2][7:0] != data])
        )

    def test_unicode_offsets_and_conversion(self):
        raw = "А😀B".encode()
        source = self.array(raw)
        output = self.array(bytes(20))
        state = self.state_
        self.assertEqual(StringUtil.codePointCount(state, source, 0, len(raw)), 3)
        self.assertEqual(StringUtil.offsetByCodePoints(state, source, 0, len(raw), 6, -1), 2)
        self.assertEqual(StringUtil.codePointAt(state, source, 0, len(raw), 2, output, 0), 4)
        self.assertEqual(self.read(output, 4), "😀".encode())
        count = StringUtil.convertTo(state, source, 0, len(raw), output, 0, StringUtil.UTF_16_LE)
        self.assertEqual(self.read(output, count), "А😀B".encode("utf-16-le"))
        with self.assertRaises(StringException):
            StringUtil.convertTo(state, source, 0, len(raw), output, 0, StringUtil.UCS_2)
        with self.assertRaises(StringException) as caught:
            StringUtil.convertTo(state, source, 0, len(raw), output, 0, StringUtil.GSM_7)
        self.assertEqual(caught.exception.reason_, StringException.UNSUPPORTED_ENCODING)
        self.assertEqual(StringUtil.check(state, self.array(b"\xc0\x80"), 0, 2), 0)

    def test_signed_limits_and_int_wrap(self):
        checkCommand(self.card_, 0x13, b"-32768", expected=b"\x80\0")
        checkCommand(self.card_, 0x13, b"32768", status=0x6C02)
        checkCommand(self.card_, 0x14, b"\xff" * 4, expected=bytes(4))

    def test_long_integer_roundtrip(self):
        source = b"-9223372036854775808"
        state = self.state_
        words = state.cap_heap.newArray("short", 4)
        self.assertEqual(
            StringUtil.parseLongInteger(state, self.array(source), 0, len(source), words, 0), 4
        )
        output = self.array(bytes(20))
        size = StringUtil.valueOfLong(state, words, output, 0)
        self.assertEqual(self.read(output, size), source)
