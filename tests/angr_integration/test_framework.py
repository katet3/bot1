import unittest

from angr import claripy
from archinfo.arch_soot import SootNullConstant

from src.angr_integration import HeapError, LoaderError
from src.angr_integration.javacard_api import JavaCardSession, byteValues, integer
from src.angr_integration.javacard_api.framework import (
    AID,
    APDU,
    APDUException,
    CardRuntimeException,
    JCSystem,
    PINException,
    SystemException,
    TransactionException,
    UserException,
    Util,
)
from src.angr_integration.javacard_api.security import CryptoException
from tests.angr_integration.applet_fixture import loadProfile


class FrameworkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.session_ = JavaCardSession(loadProfile("transaction_test"))
        cls.session_.install()

    def setUp(self):
        self.state_ = self.session_.prepareCommand(
            0x04, data=b"abcde", receive_length=2, expected_length=7
        )
        self.heap_ = self.state_.cap_heap
        self.card_ = self.state_.javacard
        self.apdu_ = self.card_.apdu_

    def array(self, values):
        reference = self.heap_.newArray("byte", len(values))
        self.heap_.writeSlice(reference, 0, values)
        return reference

    def read(self, reference, length, offset=0):
        return byteValues(self.state_, self.heap_.readSlice(reference, offset, length), "array")

    def test_partial_input_and_multiple_sends(self):
        state, apdu = self.state_, self.apdu_
        buffer = APDU.getCurrentAPDUBuffer(state)
        self.assertEqual(APDU.getCurrentAPDU(state), apdu)
        self.assertEqual(APDU.getCurrentState(state, apdu), APDU.STATE_INITIAL)
        self.assertEqual(APDU.setIncomingAndReceive(state, apdu), 2)
        self.assertEqual(APDU.getCurrentState(state, apdu), APDU.STATE_PARTIAL_INCOMING)
        self.assertEqual(APDU.getIncomingLength(state, apdu), 5)
        self.assertEqual(APDU.getOffsetCdata(state, apdu), 5)
        self.assertEqual(self.read(buffer, 5, 5), b"ab\0\0\0")
        self.assertEqual(APDU.receiveBytes(state, apdu, 7), 3)
        self.assertEqual(APDU.receiveBytes(state, apdu, 10), 0)
        self.assertEqual(self.read(buffer, 5, 5), b"abcde")
        self.assertEqual(APDU.getCurrentState(state, apdu), APDU.STATE_FULL_INCOMING)
        self.assertEqual(APDU.setOutgoing(state, apdu), 7)
        self.assertEqual(APDU.getCurrentState(state, apdu), APDU.STATE_OUTGOING)
        APDU.setOutgoingLength(state, apdu, 5)
        self.assertEqual(APDU.getCurrentState(state, apdu), APDU.STATE_OUTGOING_LENGTH_KNOWN)
        APDU.sendBytes(state, apdu, 5, 2)
        self.heap_.writeArray(buffer, 5, 0)
        self.assertEqual(APDU.getCurrentState(state, apdu), APDU.STATE_PARTIAL_OUTGOING)
        APDU.sendBytesLong(state, apdu, self.array(b"XYZ"), 0, 3)
        self.assertEqual(APDU.getCurrentState(state, apdu), APDU.STATE_FULL_OUTGOING)
        self.assertEqual(byteValues(state, self.card_.response_, "out"), b"abXYZ")

    def test_short_apdu_rejects_illegal_sequences_and_bounds(self):
        state, apdu = self.state_, self.apdu_
        for method, args in (
            (APDU.sendBytes, (0, 1)),
            (APDU.receiveBytes, (0,)),
            (APDU.getIncomingLength, ()),
            (APDU.setOutgoingLength, (1,)),
        ):
            with (
                self.subTest(method=method.__name__),
                self.assertRaisesRegex(APDUException, "ILLEGAL_USE"),
            ):
                method(state, apdu, *args)
        APDU.setIncomingAndReceive(state, apdu)
        with self.assertRaisesRegex(APDUException, "BUFFER_BOUNDS"):
            APDU.receiveBytes(state, apdu, -1)
        with self.assertRaisesRegex(APDUException, "ILLEGAL_USE"):
            APDU.setIncomingAndReceive(state, apdu)
        APDU.setOutgoing(state, apdu)
        with self.assertRaisesRegex(APDUException, "ILLEGAL_USE"):
            APDU.setOutgoing(state, apdu)
        for length in (-1, 257):
            with self.assertRaisesRegex(APDUException, "BAD_LENGTH"):
                APDU.setOutgoingLength(state, apdu, length)
        APDU.setOutgoingLength(state, apdu, 2)
        with self.assertRaisesRegex(APDUException, "BUFFER_BOUNDS"):
            APDU.sendBytes(state, apdu, 259, 2)
        with self.assertRaisesRegex(APDUException, "ILLEGAL_USE"):
            APDU.sendBytes(state, apdu, 0, 3)
        self.assertEqual(self.card_.response_, ())
        APDU.sendBytes(state, apdu, 0, 2)
        with self.assertRaisesRegex(APDUException, "ILLEGAL_USE"):
            APDU.sendBytes(state, apdu, 0, 1)
        for length in (0, -1, 257, False):
            with self.assertRaisesRegex(LoaderError, "expected_length"):
                self.session_.prepareCommand(3, expected_length=length)

    def test_empty_and_maximum_short_response(self):
        for count in (0, 256):
            state = self.state_.copy()
            APDU.setOutgoingAndSend(state, self.apdu_, 0, count)
            self.assertEqual(len(state.javacard.response_), count)
            self.assertEqual(APDU.getCurrentState(state, self.apdu_), APDU.STATE_FULL_OUTGOING)

    def test_signed_short_roundtrip_keeps_symbolic_bytes(self):
        state = self.state_
        array = self.array(b"abcd")
        self.assertEqual(Util.setShort(state, array, 1, -2), 3)
        self.assertEqual(self.read(array, 4), b"a\xff\xfed")
        self.assertEqual(integer(state, Util.getShort(state, array, 1), "short"), -2)
        with self.assertRaisesRegex(HeapError, "array_bounds"):
            Util.setShort(state, array, 3, 7)
        self.assertEqual(self.read(array, 4), b"a\xff\xfed")
        value = claripy.BVS("test_short", 16)
        Util.setShort(state, array, 0, value)
        self.assertFalse(
            state.solver.satisfiable(
                extra_constraints=[Util.getShort(state, array, 0) != value.sign_extend(16)]
            )
        )

    def test_compare_unsigned_bytes_and_overlap(self):
        state = self.state_
        left, right = self.array((0x80, 0)), self.array((127, 255))
        for first, second, count, expected in (
            (left, right, 2, 1),
            (right, left, 2, -1),
            (left, left, 2, 0),
            (left, right, 0, 0),
        ):
            self.assertEqual(
                integer(state, Util.arrayCompare(state, first, 0, second, 0, count), "compare"),
                expected,
            )
        target = self.array(b"abcde")
        Util.arrayCopyNonAtomic(state, target, 0, target, 1, 4)
        self.assertEqual(self.read(target, 5), b"aabcd")

    def test_non_atomic_writes_survive_only_in_the_changed_ranges_and_path(self):
        state = self.state_
        target, source = self.array(b"abcdef"), self.array(b"123456")
        JCSystem.beginTransaction(state)
        Util.arrayCopy(state, source, 0, target, 0, 6)
        sibling = state.copy()
        Util.arrayFillNonAtomic(state, target, 1, 2, ord("X"))
        Util.arrayCopyNonAtomic(state, target, 3, target, 4, 2)
        Util.setShort(state, target, 1, 0x4142)
        self.assertEqual(self.read(target, 6), b"1AB445")
        JCSystem.abortTransaction(state)
        JCSystem.abortTransaction(sibling)
        self.assertEqual(self.read(target, 6), b"aXXd45")
        self.assertEqual(
            byteValues(sibling, sibling.cap_heap.readSlice(target, 0, 6), "copy"), b"abcdef"
        )

    def test_transient_arrays_follow_event_and_skip_rollback(self):
        state = self.state_
        data = JCSystem.makeTransientByteArray(state, 1, JCSystem.CLEAR_ON_RESET)
        flags = JCSystem.makeTransientBooleanArray(state, 1, JCSystem.CLEAR_ON_DESELECT)
        numbers = JCSystem.makeTransientShortArray(state, 1, JCSystem.CLEAR_ON_DESELECT)
        objects = JCSystem.makeTransientObjectArray(state, 1, JCSystem.CLEAR_ON_RESET)
        persistent = self.array(b"x")
        self.assertEqual(JCSystem.isTransient(state, data), 1)
        self.assertEqual(JCSystem.isTransient(state, numbers), 2)
        self.assertEqual(JCSystem.isTransient(state, SootNullConstant()), 0)
        self.assertEqual(JCSystem.isTransient(state, persistent), 0)
        JCSystem.beginTransaction(state)
        for array, value in ((data, 12), (flags, 1), (numbers, -1), (objects, persistent)):
            self.heap_.writeArray(array, 0, value)
        JCSystem.abortTransaction(state)
        self.assertEqual(integer(state, self.heap_.readArray(numbers, 0), "number"), -1)
        self.card_.deselect()
        self.assertEqual(self.read(data, 1), bytes([12]))
        self.assertEqual(self.heap_.readArray(objects, 0), persistent)
        for array in (flags, numbers):
            self.assertEqual(integer(state, self.heap_.readArray(array, 0), "number"), 0)
        self.card_.reset()
        self.assertEqual(self.read(data, 1), bytes(1))
        self.assertIsInstance(self.heap_.readArray(objects, 0), SootNullConstant)
        self.assertEqual(self.read(persistent, 1), b"x")

    def test_transaction_errors_report_java_reasons(self):
        state = self.state_
        self.assertEqual(JCSystem.getTransactionDepth(state), 0)
        for method in (JCSystem.abortTransaction, JCSystem.commitTransaction):
            with self.assertRaises(TransactionException) as error:
                method(state)
            self.assertEqual(error.exception.reason_, TransactionException.NOT_IN_PROGRESS)
        with self.assertRaises(SystemException) as error:
            JCSystem.makeTransientByteArray(state, 3, 0)
        self.assertEqual(error.exception.reason_, SystemException.ILLEGAL_VALUE)
        JCSystem.beginTransaction(state)
        self.assertEqual(JCSystem.getTransactionDepth(state), 1)
        with self.assertRaisesRegex(TransactionException, "IN_PROGRESS"):
            JCSystem.beginTransaction(state)
        JCSystem.commitTransaction(state)
        self.assertEqual(JCSystem.getTransactionDepth(state), 0)

    def test_aid_identity_and_content(self):
        state = self.state_
        aid = JCSystem.getAID(state)
        data = self.array(self.session_.aid_)
        self.assertEqual(JCSystem.lookupAID(state, data, 0, 6), aid)
        other = self.heap_.newObject(AID.class_name_)
        AID.initialize(state, other, data, 0, 6)
        self.assertNotEqual(other, aid)
        self.assertEqual(integer(state, AID.equalsObject(state, aid, other), "equal"), 1)
        self.assertEqual(integer(state, JCSystem.isAppletActive(state, other), "active"), 1)
        self.heap_.writeArray(data, 5, 42)
        self.assertIsInstance(JCSystem.lookupAID(state, data, 0, 6), SootNullConstant)
        self.assertEqual(integer(state, AID.equals(state, other, data, 0, 6), "equal"), 0)
        self.assertEqual(integer(state, AID.partialEquals(state, other, data, 0, 5), "prefix"), 1)
        another = self.heap_.newObject(AID.class_name_)
        AID.initialize(state, another, data, 0, 6)
        self.assertEqual(integer(state, AID.ridEquals(state, aid, another), "RID"), 1)
        self.assertEqual(AID.equalsObject(state, aid, SootNullConstant()), 0)
        self.assertEqual(AID.equalsObject(state, aid, data), 0)
        self.assertEqual(AID.getBytes(state, aid, data, 0), 6)
        self.assertEqual(self.read(data, 6), self.session_.aid_)
        self.assertEqual(AID.getPartialBytes(state, aid, 2, data, 0, 0), 4)
        self.assertEqual(self.read(data, 4), self.session_.aid_[2:])
        self.card_.deselect()
        self.assertEqual(JCSystem.isAppletActive(state, aid), 0)

    def test_exception_instance_and_throw_it(self):
        state = self.state_
        for cls in (
            UserException,
            CardRuntimeException,
            PINException,
            APDUException,
            SystemException,
            TransactionException,
            CryptoException,
        ):
            with self.subTest(cls=cls):
                reference = self.heap_.newObject(cls.class_name_)
                cls.initialize(state, reference, 1)
                sibling = state.copy()
                cls.setReason(state, reference, -2)
                self.assertEqual(integer(state, cls.getReason(state, reference), "reason"), -2)
                self.assertEqual(integer(sibling, cls.getReason(sibling, reference), "reason"), 1)
                with self.assertRaises(cls) as error:
                    cls.throwIt(state, 1)
                self.assertEqual(error.exception.reason_, 1)
