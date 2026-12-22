import tempfile
import unittest
from pathlib import Path

from angr import claripy

from src.angr_integration import LoaderError
from src.angr_integration.javacard_api import CardConfiguration, JavaCardSession, byteValues
from src.angr_integration.javacard_api.framework import (
    JCSystem,
    SystemException,
    TransactionException,
)
from src.pipeline import loadApplet
from tests.angr_integration.applet_fixture import (
    assertShortPaths,
    capPath,
    checkCommand,
    receiveCommand,
)


class PlatformTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.loaded_ = loadApplet(capPath("platform_test"))

    def install(self, **settings):
        session = JavaCardSession(self.loaded_, configuration=CardConfiguration(**settings))
        session.install()
        return session

    def test_protocol_and_wait_extension_lifetime(self):
        card = self.install(in_block_size=128, out_block_size=96, node_address=0xE2, version=0x0301)
        checkCommand(card, 0x10, expected=bytes.fromhex("01E2008000600301"))
        self.assertEqual(card.state_.javacard.wait_extensions_, 1)
        checkCommand(card, 0x14, status=0x6F01)
        self.assertEqual(card.state_.javacard.wait_extensions_, 0)
        checkCommand(card, 0x13, expected=b"\0\4")
        self.assertFalse(card.state_.javacard.no_chaining_)

    def test_t0_protocol(self):
        card = self.install(protocol=0, node_address=3)
        checkCommand(card, 0x10, expected=bytes.fromhex("0000000101020300"))

    def test_invalid_configuration(self):
        for settings in (
            dict(protocol=2),
            dict(out_block_size=2),
            dict(commit_bytes=-1),
            dict(reset_bytes=True),
        ):
            with self.subTest(settings=settings), self.assertRaises(LoaderError):
                CardConfiguration(**settings)

    def test_reference_equality_and_null_receiver(self):
        parameter = claripy.BVS("p1", 8)
        run = self.install().transmit(0x12, parameter)
        expected = claripy.If(parameter == 0, claripy.BVV(1, 16), claripy.BVV(2, 16))
        assertShortPaths(self, run, expected, 2)

    def test_memory_overloads_and_abort(self):
        card = self.install(persistent_bytes=100000, commit_bytes=32)
        state = card.state_
        available = JCSystem.getAvailableMemory(state, 0)
        self.assertEqual(available, 32767)
        response = receiveCommand(card, 0x11)
        self.assertTrue(65535 < int.from_bytes(response[:4], "big") < 100000)
        self.assertEqual(response[4:], bytes.fromhex("7FFF0020001E0000"))
        self.assertEqual(JCSystem.getUnusedCommitCapacity(card.state_), 32)

    def test_commit_buffer_is_atomic_and_counts_overlaps_once(self):
        state = self.install(commit_bytes=3).state_
        heap = state.cap_heap
        storage = heap.newArray("byte", 5)
        temporary = JCSystem.makeTransientByteArray(state, 5, 1)
        state.javacard.begin()
        heap.writeSlice(storage, 0, b"12")
        heap.writeSlice(storage, 1, b"34")
        heap.writeSlice(temporary, 0, b"abcde")
        self.assertEqual(JCSystem.getUnusedCommitCapacity(state), 0)
        with self.assertRaises(TransactionException) as caught:
            heap.writeSlice(storage, 2, b"56")
        self.assertEqual(caught.exception.reason_, TransactionException.BUFFER_FULL)
        self.assertEqual(byteValues(state, heap.readSlice(storage, 0, 5), "data"), b"134\0\0")
        state.javacard.abort()
        self.assertEqual(byteValues(state, heap.readSlice(storage, 0, 5), "data"), bytes(5))
        self.assertEqual(byteValues(state, heap.readSlice(temporary, 0, 5), "data"), b"abcde")

    def test_symbolic_array_write_counts_only_distinct_indices(self):
        parameter = claripy.BVS("index", 8)
        run = self.install(commit_bytes=1).transmit(0x17, parameter)
        self.assertFalse(run.active or run.errored)
        self.assertEqual(len(run.completed), 2)
        accepted = set(range(0, 256, 8))
        by_status = {
            state.solver.eval(state.javacard.status_): set(state.solver.eval_upto(parameter, 256))
            for state in run.completed
        }
        self.assertEqual(by_status, {0x9000: accepted, 0x6F03: set(range(256)) - accepted})
        self.assertTrue(all(not state.javacard.commit_entries_ for state in run.completed))

    def test_symbolic_capacity_without_overflow_keeps_one_path(self):
        parameter = claripy.BVS("index", 8)
        state = self.install(commit_bytes=5).transmit(0x17, parameter).uniqueState()
        self.assertIsNotNone(state)
        high, low = state.javacard.response_
        capacity = claripy.Concat(high[7:0], low[7:0])
        expected = claripy.If((parameter & 7) == 0, claripy.BVV(4, 16), claripy.BVV(3, 16))
        self.assertFalse(state.solver.satisfiable(extra_constraints=[capacity != expected]))

    def test_transient_exhaustion_and_unknown_types(self):
        state = self.install(deselect_bytes=6).state_
        JCSystem.makeTransientShortArray(state, 3, 2)
        self.assertEqual(JCSystem.getAvailableMemory(state, 2), 0)
        with self.assertRaises(SystemException) as caught:
            JCSystem.makeTransientByteArray(state, 1, 2)
        self.assertEqual(caught.exception.reason_, SystemException.NO_TRANSIENT_SPACE)
        with self.assertRaises(SystemException):
            JCSystem.getAvailableMemory(state, 3)
        with self.assertRaises(SystemException):
            JCSystem.makeGlobalArray(state, 0, 1)

    def test_global_array_access_and_reset(self):
        card = self.install()
        checkCommand(card, 0x15, expected=b"\0\1")
        state = card.state_
        for kind, name in JCSystem.ARRAY_TYPES.items():
            reference = JCSystem.makeGlobalArray(state, kind, 3)
            self.assertEqual(reference.type, name + "[]")
            self.assertNotIn(reference.allocation_id, state.javacard.owners_)
            self.assertEqual(JCSystem.isTransient(state, reference), JCSystem.CLEAR_ON_RESET)
        data = JCSystem.makeGlobalArray(state, 2, 3)
        state.cap_heap.writeSlice(data, 0, b"abc")
        state.javacard.reset()
        self.assertEqual(byteValues(state, state.cap_heap.readSlice(data, 0, 3), "data"), bytes(3))

    def test_uninstall_checks_active_context_and_foreign_references(self):
        card = self.install()
        aid = card.selectedAid()
        self.assertEqual(card.uninstall(aid).summary()["completed"][0]["sw"], "6985")
        checkCommand(card, 0x16, mode=1, expected=b"\0\0")
        card.deselect()
        self.assertEqual(card.uninstall(aid).summary()["completed"][0]["sw"], "6985")
        card.select(aid)
        checkCommand(card, 0x16, expected=b"\0\1")
        card.deselect()
        self.assertEqual(card.uninstall(aid).summary()["completed"][0]["sw"], "9000")
        self.assertFalse(card.installedAids())
        self.assertNotIn(aid, card.state_.javacard.owners_.values())
        self.assertEqual(card.uninstall(aid).summary()["completed"][0]["sw"], "6A82")
        card.install()
        self.assertEqual(card.selectedAid(), aid)

    def test_empty_card_and_configuration_roundtrip(self):
        card = self.install(protocol=0)
        aid = card.selectedAid()
        card.deselect()
        card.uninstall(aid)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            card.saveState(path)
            with self.assertRaisesRegex(LoaderError, "configuration"):
                JavaCardSession(self.loaded_).loadState(path)
            restored = JavaCardSession(self.loaded_, configuration=CardConfiguration(protocol=0))
            restored.loadState(path)
        self.assertFalse(restored.installedAids())
        restored.install()
        self.assertEqual(restored.selectedAid(), aid)
