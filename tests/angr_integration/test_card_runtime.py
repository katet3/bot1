import json
import tempfile
import unittest
from pathlib import Path

from angr import claripy
from archinfo.arch_soot import SootNullConstant

from src.angr_integration import HeapError, LoaderError
from src.angr_integration.javacard_api import JavaCardSession
from src.angr_integration.javacard_api.framework import APDU, APDUException, JCSystem
from src.angr_integration.javacard_api.runtime.transport import (
    decodeChannel,
    encodeChannel,
)
from src.pipeline import loadApplet
from tests.angr_integration.applet_fixture import assertShortPaths, capPath

SERVER = bytes.fromhex("F04341524401")
CLIENT = bytes.fromhex("F04341524402")


class CardRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.loaded_ = loadApplet(capPath("card_test"))
        cls.single_ = loadApplet(capPath("dispatch_test"))
        session = JavaCardSession(cls.loaded_)
        session.install(SERVER, parameters=b"\x0a", control_info=b"\xaa\xbb")
        session.install(CLIENT, parameters=SERVER)
        cls.installed_ = session.snapshot()

    def setUp(self):
        self.card_ = JavaCardSession(self.loaded_)
        self.card_.restore(self.installed_)

    def verify(self, run, expected="", status="9000"):
        self.assertFalse(run.active)
        if run.errored:
            raise run.errored[0].error
        self.assertEqual(len(run.completed), 1)
        result = run.summary()["completed"][0]
        self.assertEqual((result["sw"], result["response_hex"]), (status, expected))
        return run.completed[0]

    def test_multiple_applets_need_explicit_source_and_selection(self):
        self.assertEqual(self.card_.availableAids(), (SERVER, CLIENT))
        self.assertEqual(self.card_.installedAids(), (SERVER, CLIENT))
        self.assertIsNone(self.card_.selectedAid())
        self.verify(self.card_.transmit(0x20), status="6999")
        with self.assertRaisesRegex(LoaderError, "applet_aid"):
            self.card_.install()
        self.verify(self.card_.select(SERVER.hex()))
        self.verify(self.card_.transmit(0x20), "000A")
        self.verify(self.card_.transmit(0x11), SERVER.hex().upper())
        self.verify(self.card_.select(b"absent"), status="6A82")
        self.assertEqual(self.card_.selectedAid(), SERVER)

    def test_custom_aids_registration_and_installation_rollback(self):
        instance = bytes.fromhex("F04341524403")
        self.card_.install(SERVER, instance_aid=instance, parameters=b"\x17")
        self.verify(self.card_.select(instance))
        self.verify(self.card_.transmit(0x20), "0017")
        previous = self.card_.state_
        with self.assertRaisesRegex(LoaderError, "already installed"):
            self.card_.install(CLIENT, instance_aid=instance, parameters=SERVER)
        with self.assertRaisesRegex(LoaderError, "install failed"):
            self.card_.install(SERVER, instance_aid=b"newapp")
        self.assertIs(previous, self.card_.state_)
        self.verify(self.card_.select(SERVER))
        self.verify(self.card_.transmit(0x20), "000A")

    def test_installation_parameter_bounds(self):
        fresh = JavaCardSession(self.loaded_)
        for invalid in (b"1234", bytes(17), "123", "xx"):
            with self.subTest(aid=invalid), self.assertRaises(LoaderError):
                fresh.install(SERVER, instance_aid=invalid, parameters=b"\x01")
        with self.assertRaisesRegex(LoaderError, "127"):
            fresh.install(SERVER, control_info=bytes(118), parameters=b"\x01")
        self.assertEqual(fresh.installedAids(), ())
        fresh.install(SERVER, control_info=bytes(117), parameters=b"\x01")
        self.verify(fresh.select(SERVER))
        self.verify(fresh.transmit(0x20), "0001")

    def test_select_rejection_leaves_channel_unselected(self):
        self.card_.install(SERVER, instance_aid=b"reject", parameters=b"\xff")
        self.verify(self.card_.select(CLIENT))
        self.verify(self.card_.select(b"reject"), status="6999")
        self.assertEqual(self.card_.channels(), {0: None})
        self.verify(self.card_.transmit(0x11), status="6999")
        self.verify(self.card_.select(CLIENT))
        self.verify(self.card_.transmit(0x10), "0201000000")

    def test_multiselectable_callbacks_and_last_deselection(self):
        self.verify(self.card_.select(SERVER))
        self.verify(self.card_.transmit(0x10), "0100000000")
        self.verify(self.card_.select(SERVER, channel=2))
        self.verify(self.card_.transmit(0x10, cla=2), "0400020201")
        self.verify(self.card_.closeChannel(2))
        self.verify(self.card_.transmit(0x10), "0403000002")
        self.verify(self.card_.select(CLIENT, channel=5))
        self.verify(self.card_.transmit(0x10, channel=5), "0200050500")
        self.verify(self.card_.deselect())
        self.verify(self.card_.select(SERVER))
        self.verify(self.card_.transmit(0x10), "0605000003")
        self.verify(self.card_.closeChannel(5))
        self.verify(self.card_.deselect())
        self.verify(self.card_.select(SERVER))
        self.verify(self.card_.transmit(0x10), "0706000000")

    def test_non_multiselectable_applet_and_static_package_image(self):
        card = JavaCardSession(self.single_)
        (source,) = card.availableAids()
        card.install(select=False)
        card.install(instance_aid=b"second", select=False)
        self.verify(card.select(source))
        self.verify(card.transmit(0x11, p1=2), "0006")
        self.verify(card.select(b"second", channel=3), status="6985")
        self.assertEqual(card.channels(), {0: source, 3: None})
        self.verify(card.select(b"second"))
        self.verify(card.transmit(0x12), "0067")
        with self.assertRaisesRegex(LoaderError, "Deselect"):
            card.install(instance_aid=b"third")
        isolated = JavaCardSession(self.single_, isolate_instances=True)
        isolated.install()
        isolated.install(instance_aid=b"second")
        self.verify(isolated.transmit(0x11, p1=2), "0006")
        self.verify(isolated.select(b"second", channel=3))
        self.verify(isolated.transmit(0x12, channel=3), "0064")
        self.verify(isolated.transmit(0x12), "0067")

    def test_reset_preserves_installation_and_persistent_objects(self):
        self.verify(self.card_.select(CLIENT))
        self.verify(self.card_.select(SERVER, channel=4))
        self.verify(self.card_.transmit(0x21, 5, 1), "000F")
        self.verify(self.card_.transmit(0x10, channel=4), "0200040400")
        self.card_.reset()
        self.assertEqual(self.card_.channels(), {0: None})
        self.verify(self.card_.transmit(0x20, channel=4), status="6881")
        self.verify(self.card_.select(SERVER))
        self.verify(self.card_.transmit(0x20), "000F")
        self.verify(self.card_.transmit(0x10), "0300000000")

    def test_raw_channel_management_and_select_file(self):
        raw = self.card_.transmitRaw
        self.verify(raw(bytes.fromhex("0070000001")), "01")
        self.verify(raw(bytes.fromhex("0070000002")), status="6C01")
        self.verify(raw(bytes.fromhex("00700001")), status="6A86")
        self.verify(raw(bytes.fromhex("00700013")))
        self.verify(raw(bytes.fromhex("4FA4040006") + CLIENT))
        self.verify(raw(bytes.fromhex("4F100000")), "0100131300")
        self.verify(raw(bytes.fromhex("4F700002")))
        self.assertEqual(self.card_.selectedAid(2), CLIENT)
        self.verify(raw(bytes.fromhex("02708013")))
        self.verify(raw(bytes.fromhex("00708013")), status="6200")
        self.verify(raw(bytes.fromhex("00708000")), status="6A81")
        self.verify(raw(bytes.fromhex("4F100000")), status="6881")
        self.verify(raw(bytes.fromhex("00700014")), status="6A81")

    def test_only_plain_select_with_exact_name_changes_applet(self):
        self.verify(self.card_.select(SERVER))
        for cla, p2 in ((0x0C, 0), (0x10, 0), (0x80, 0), (0x00, 1), (0x20, 0)):
            with self.subTest(cla=cla, p2=p2):
                self.verify(self.card_.transmit(0xA4, 4, p2, CLIENT, cla=cla), status="6D00")
                self.assertEqual(self.card_.selectedAid(), SERVER)
        self.verify(self.card_.transmit(0xA4, 4, 0x1C, CLIENT))
        self.assertEqual(self.card_.selectedAid(), CLIENT)
        self.verify(self.card_.transmitRaw(bytes.fromhex("0C70000001")), status="6882")
        self.assertEqual(self.card_.channels(), {0: CLIENT})

    def test_failed_channel_copy_does_not_open_a_channel(self):
        card = JavaCardSession(self.single_)
        (source,) = card.availableAids()
        card.install(select=False)
        self.verify(card.select(source, channel=2))
        self.verify(card.transmitRaw(bytes.fromhex("0270000001")), status="6985")
        self.assertEqual(card.channels(), {0: None, 2: source})
        with self.assertRaisesRegex(LoaderError, "6985"):
            card.openChannel(3, origin=2)
        self.assertEqual(card.channels(), {0: None, 2: source})

    def test_apdu_class_flags_survive_buffer_changes(self):
        self.verify(self.card_.select(CLIENT))
        self.verify(self.card_.select(CLIENT, channel=5))
        for cla, expected in (
            (0x00, (0, 0, 1, 1)),
            (0x1C, (1, 1, 1, 1)),
            (0x61, (0, 1, 1, 1)),
            (0xC1, (0, 0, 0, 1)),
            (0xFF, (1, 1, 0, 0)),
            (0x20, (0, 0, 1, 0)),
        ):
            state = self.card_.prepareCommand(0x10, cla=cla)
            state.cap_heap.writeArray(state.javacard.buffer_, 0, 0)
            methods = (
                APDU.isCommandChainingCLA,
                APDU.isSecureMessagingCLA,
                APDU.isISOInterindustryCLA,
                APDU.isValidCLA,
            )
            flags = tuple(method(state, state.javacard.apdu_).concrete_value for method in methods)
            self.assertEqual(flags, expected)
        with self.assertRaisesRegex(LoaderError, "channel 19"):
            self.card_.prepareCommand(0x10, cla=0xFE, channel=19)

    def test_channel_range_and_encoding(self):
        for number in range(20):
            for cla in (0, 0x80):
                self.assertEqual(decodeChannel(encodeChannel(cla, number)), number)
            if number:
                self.assertEqual(self.card_.openChannel(), number)
        self.verify(self.card_.transmitRaw(bytes.fromhex("0070000001")), status="6A81")
        for invalid in (0, -1, 20, True):
            with self.subTest(channel=invalid), self.assertRaises(LoaderError):
                self.card_.openChannel(invalid)
        with self.assertRaises(LoaderError):
            self.card_.closeChannel(0)

    def test_extended_echo_and_partial_reception(self):
        data = bytes(range(256)) * 2
        self.verify(self.card_.select(CLIENT))
        response = data.hex().upper()
        self.verify(self.card_.transmit(0x30, data=data, receive_length=13), response)
        self.verify(
            self.card_.transmitRaw(bytes.fromhex("00300000000200") + data + b"\x02\x00"), response
        )
        self.verify(
            self.card_.transmitRaw(bytes.fromhex("00300000000200") + data + b"\x00\x00"), response
        )
        self.verify(self.card_.transmitRaw(bytes.fromhex("003000000361626303")), "616263")
        self.verify(self.card_.transmit(0x30, data=data, expected_length=511), status="6700")
        self.verify(self.card_.transmit(0x30, data=b"abc", extended=True), "616263")

    def test_extended_boundaries_and_header(self):
        self.verify(self.card_.select(CLIENT))
        state = self.card_.prepareCommand(0x30, data=bytes(32767), expected_length=32767)
        reference = state.javacard.apdu_
        header = state.cap_heap.readSlice(state.javacard.buffer_, 0, 7)
        self.assertEqual(
            [item.concrete_value & 255 for item in header], [0, 0x30, 0, 0, 0, 127, 255]
        )
        self.assertEqual(APDU.setIncomingAndReceive(state, reference), 253)
        self.assertEqual(APDU.getOffsetCdata(state, reference), 7)
        self.assertEqual(APDU.getIncomingLength(state, reference), 32767)
        self.assertEqual(APDU.setOutgoing(state, reference), 32767)
        with self.assertRaisesRegex(APDUException, "BAD_LENGTH"):
            APDU.setOutgoingLength(state, reference, 32768)
        APDU.setOutgoingLength(state, reference, 32767)
        with self.assertRaises(LoaderError):
            self.card_.prepareCommand(0x30, data=bytes(32768))

    def test_rejects_malformed_and_unsupported_commands(self):
        self.verify(self.card_.select(SERVER))
        for packet in (
            "",
            "000102",
            "0020000001FFFF00",
            "002000000000",
            "00200000000000FF",
            "002000000000F0",
        ):
            with self.subTest(packet=packet):
                self.verify(self.card_.transmitRaw(bytes.fromhex(packet)), status="6700")
        self.verify(self.card_.transmit(0x20, data=bytes(256)), status="6700")
        with self.assertRaisesRegex(LoaderError, "ExtendedLength"):
            self.card_.prepareCommand(0x20, expected_length=300)
        self.verify(self.card_.transmit(0x20), "000A")

    def test_cross_applet_calls_and_active_aids(self):
        self.verify(self.card_.select(CLIENT))
        state = self.card_.prepareCommand(0x21, 1, 1)
        client = JCSystem.getAID(state)
        array = state.cap_heap.newArray("byte", len(SERVER))
        state.cap_heap.writeSlice(array, 0, SERVER)
        server = JCSystem.lookupAID(state, array, 0, len(SERVER))
        self.assertNotEqual(server, client)
        self.assertEqual(server, state.javacard.registered_aids_[SERVER])
        self.assertEqual(JCSystem.isAppletActive(state, server).concrete_value, 0)
        self.assertEqual(JCSystem.isAppletActive(state, client).concrete_value, 1)
        self.verify(self.card_.transmit(0x21, 4, 0), status="6985")
        self.verify(self.card_.transmit(0x21, 4, 1), "000E")
        self.verify(self.card_.transmit(0x22, 0, 1), "0000")
        self.verify(self.card_.transmit(0x23, 0, 1), "FFF0")
        self.verify(self.card_.select(SERVER))
        self.verify(self.card_.transmit(0x20), "000E")

    def test_isolation_allows_shareable_and_restores_context_on_exception(self):
        card = JavaCardSession(self.loaded_, isolate_instances=True)
        card.install(SERVER, parameters=b"\x05")
        card.install(CLIENT, parameters=SERVER)
        self.verify(card.select(CLIENT))
        self.verify(card.transmit(0x21, 4, 1), "0009")
        self.verify(card.transmit(0x22, 0, 1), "0001")
        self.verify(card.transmit(0x23, 0, 1), "1234")
        end = self.verify(card.transmit(0x21, 255, 1), "FFFE")
        self.assertEqual(end.javacard.owner_aid_, CLIENT)
        self.assertIsInstance(JCSystem.getPreviousContextAID(end), SootNullConstant)
        server = end.javacard.registrations_[SERVER]
        with self.assertRaisesRegex(HeapError, "context_access"):
            end.cap_heap.readField(server, server.type, "field_t2_1", "short")
        with self.assertRaisesRegex(HeapError, "context_access"):
            end.cap_heap.castReference(server, server.type)
        self.verify(card.select(SERVER))
        self.verify(card.transmit(0x20), "0009")

    def test_symbolic_cla_covers_all_channel_encodings(self):
        self.verify(self.card_.select(SERVER))
        self.verify(self.card_.select(CLIENT, channel=5))
        previous = self.card_.state_
        cla = claripy.BVS("class_byte", 8)
        run = self.card_.transmit(0x11, cla=cla)
        self.assertIs(self.card_.state_, previous)
        self.assertFalse(run.errored or run.active)
        self.assertEqual(len(run.completed), 20)
        routes = {}
        for state, response in zip(run.completed, run.summary()["completed"], strict=True):
            for value in state.solver.eval_upto(cla, 256):
                self.assertNotIn(value, routes)
                number = decodeChannel(value)
                self.assertEqual(state.javacard.channel_, number)
                target = {0: SERVER, 5: CLIENT}.get(number)
                self.assertEqual(response["sw"], "9000" if target else "6881")
                self.assertEqual(bytes.fromhex(response["response_hex"]), target or b"")
                routes[value] = number
        self.assertEqual(len(routes), 256)

    def test_symbolic_select_partitions_registered_and_unknown_aids(self):
        suffix = claripy.BVS("aid_suffix", 8)
        result = self.card_.transmit(0xA4, 4, data=(*SERVER[:-1], suffix))
        self.assertFalse(result.errored or result.active)
        self.assertEqual(len(result.completed), 3)
        self.assertIsNone(self.card_.selectedAid())
        for end in result.completed:
            selected = end.javacard.channels_[0]
            values = set(end.solver.eval_upto(suffix, 256))
            if selected:
                self.assertEqual(values, {selected[-1]})
                self.assertEqual(end.javacard.status_.concrete_value, 0x9000)
            else:
                self.assertEqual(values, set(range(256)) - {1, 2})
                self.assertEqual(end.javacard.status_.concrete_value, 0x6999)

    def test_symbolic_selection_keeps_independent_card_states(self):
        suffix = claripy.BVS("selection", 8)
        run = self.card_.transmit(0xA4, 4, data=(*SERVER[:-1], suffix))
        self.assertIsNone(run.uniqueState())
        choices = {state.javacard.channels_[0]: state for state in run.completed}
        self.card_.choose(choices[SERVER])
        self.verify(self.card_.select(CLIENT, channel=5))
        self.verify(self.card_.transmit(0x21, 1, 1, channel=5), "000B")
        self.card_.choose(choices[CLIENT])
        self.assertEqual(self.card_.channels(), {0: CLIENT})
        self.verify(self.card_.select(SERVER))
        self.verify(self.card_.transmit(0x20), "000A")

    def test_step_limit_preserves_last_completed_command(self):
        selected = self.card_.select(SERVER)
        self.assertIs(selected.uniqueState(), self.card_.state_)
        interrupted = self.card_.transmit(0x11, max_steps=1)
        self.assertTrue(interrupted.active)
        self.assertIsNone(interrupted.uniqueState())
        self.assertIs(selected.uniqueState(), self.card_.state_)
        with self.assertRaisesRegex(LoaderError, "completed"):
            self.card_.choose(interrupted.active[0])
        self.verify(self.card_.transmit(0x20), "000A")

    def test_apdu_is_available_only_to_the_processing_context(self):
        self.verify(self.card_.select(CLIENT))
        end = self.verify(self.card_.transmit(0x30, data=b"abc"), "616263")
        with self.assertRaisesRegex(HeapError, "context_access"):
            APDU.getCurrentAPDU(end)
        self.assertEqual(end.javacard.incoming_, ())
        self.assertTrue(
            all(
                item.concrete_value == 0
                for item in end.cap_heap.readSlice(end.javacard.buffer_, 0, 260)
            )
        )
        card = JavaCardSession(self.loaded_, isolate_instances=True)
        card.install(SERVER, parameters=b"0")
        card.install(CLIENT, parameters=SERVER)
        self.verify(card.select(CLIENT))
        prepared = card.prepareCommand(0x30)
        prepared.javacard.setOwner(SERVER)
        with self.assertRaisesRegex(HeapError, "context_access"):
            APDU.getCurrentAPDU(prepared)

    def test_symbolic_branch_snapshots_do_not_share_changes(self):
        self.verify(self.card_.select(CLIENT))
        amount = claripy.BVS("amount", 8)
        previous = self.card_.state_
        result = self.card_.transmit(0x21, amount, 1)
        self.assertIs(previous, self.card_.state_)
        self.assertEqual(len(result.completed), 2)
        good = next(
            end
            for end in result.completed
            if end.solver.satisfiable(extra_constraints=[amount == 9])
        )
        self.card_.choose(good)
        snapshot = self.card_.snapshot()
        self.verify(self.card_.select(SERVER))
        self.card_.restore(snapshot)
        self.assertEqual(self.card_.selectedAid(), CLIENT)
        self.assertFalse(self.card_.state_.solver.satisfiable(extra_constraints=[amount.SLT(0)]))
        with (
            tempfile.TemporaryDirectory() as root,
            self.assertRaisesRegex(LoaderError, "symbolic"),
        ):
            self.card_.saveState(Path(root) / "state.json")
        self.card_.restore(self.installed_)
        self.verify(self.card_.select(SERVER))
        self.verify(self.card_.transmit(0x20), "000A")

    def test_file_round_trip_and_rejection_without_mutating_current_state(self):
        self.verify(self.card_.select(CLIENT))
        self.verify(self.card_.select(SERVER, channel=5))
        self.verify(self.card_.transmit(0x21, 2, 1), "000C")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "card.json"
            self.card_.saveState(path)
            fresh = JavaCardSession(loadApplet(capPath("card_test")))
            fresh.loadState(path)
            self.assertEqual(fresh.channels(), self.card_.channels())
            self.verify(fresh.transmit(0x20, channel=5), "000C")
            self.verify(fresh.transmit(0x21, 1, 1), "000D")
            self.verify(self.card_.transmit(0x20, channel=5), "000C")
            with self.assertRaisesRegex(LoaderError, "configuration"):
                JavaCardSession(self.single_).loadState(path)
            previous = fresh.state_
            text = json.loads(path.read_text())
            text["heap"] = []
            path.write_text(json.dumps(text))
            with self.assertRaisesRegex(LoaderError, "checksum"):
                fresh.loadState(path)
            self.assertIs(fresh.state_, previous)
            self.verify(fresh.transmit(0x20, channel=5), "000D")

    def test_save_rejects_open_transaction(self):
        self.card_.state_.javacard.begin()
        with self.assertRaisesRegex(LoaderError, "between completed"):
            self.card_.snapshot()

    def test_symbolic_call_restores_client_on_both_paths(self):
        card = self.card_
        self.verify(card.select(SERVER))
        card.openChannel(5)
        self.verify(card.select(CLIENT, channel=5))
        self.verify(card.transmit(0x11, channel=5), CLIENT.hex().upper())
        amount = claripy.BVS("amount", 8)
        run = card.transmit(0x21, amount, 1, channel=5)
        expected = claripy.If(amount.SLT(0), claripy.BVV(0xFFFE, 16), amount.zero_extend(8) + 10)
        assertShortPaths(self, run, expected, 2)
        for state in run.completed:
            self.assertEqual(state.javacard.owner_aid_, CLIENT)
        self.verify(card.transmit(0x21, 4, 1, channel=5), "000E")
        self.verify(card.transmit(0x20), "000E")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "card.json"
            card.saveState(path)
            restored = JavaCardSession(self.loaded_)
            restored.loadState(path)
        self.verify(restored.transmit(0x20), "000E")
        data = bytes(range(256)) * 2
        self.verify(
            restored.transmit(0x30, data=data, channel=5, expected_length=len(data)),
            data.hex().upper(),
        )
