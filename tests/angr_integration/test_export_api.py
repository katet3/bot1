import inspect
import tempfile
import unittest
from pathlib import Path

from src.angr_integration import HeapError, LoaderError
from src.angr_integration.javacard_api import (
    ExportAPI,
    JavaCardRegistry,
    JavaCardSession,
    byteValues,
)
from src.angr_integration.javacard_api.security import (
    CryptoException,
    DSAPrivateKey,
    DSAPublicKey,
    Key,
    KeyBuilder,
    KoreanSEEDKey,
    Signature,
)
from src.export_parser import parseExport
from src.pipeline import loadApplet
from tests.angr_integration.applet_fixture import capPath
from tests.export_parser.fixtures import exampleExport


class ExportBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        export = parseExport(
            exampleExport(
                name="org/globalplatform/GPSystem",
                aid="a00000015100",
                token=5,
                methods=(
                    (3, 9, "getCardState", "()B"),
                    (4, 9, "getCardContentState", "()B"),
                    (9, 9, "setCardContentState", "(B)Z"),
                    (11, 9, "unmodeled", "()V"),
                ),
            )
        )
        cls.registry_ = JavaCardRegistry(exports=(export,))
        cls.loaded_ = loadApplet(capPath("platform_test"), api_profile=cls.registry_)

    def setUp(self):
        self.card_ = JavaCardSession(self.loaded_)
        self.card_.install()

    def invoke(self, token, *parameters):
        method = self.registry_.models_[f"a00000015100@1.0:c5:t6:m{token}"]
        return self.registry_.invoke(self.card_.state_, method, None, parameters)

    def test_explicit_export_only_and_callbacks(self):
        api = JavaCardRegistry()
        self.assertNotIn("a00000015100@1.0:c5:t6:m3", api.models_)
        self.assertNotIn("a00000015100@1.0:c5:t6:m11", self.registry_.models_)
        callbacks = set(self.loaded_.toDict()["api_callbacks"])
        self.assertEqual(len(callbacks), 19)
        for key, model in api.models_.items():
            if model.handler is None:
                self.assertIn(key, callbacks)
                with self.assertRaisesRegex(HeapError, "missing_body"):
                    api.invoke(self.card_.state_, model, None, ())
            else:
                count = len(model.params) + (1 if model.static else 2)
                inspect.signature(model.handler).bind(*[None] * count)

    def test_lifecycle_and_rollback(self):
        self.assertEqual(self.invoke(3), 15)
        self.assertEqual(self.invoke(4), 7)
        for value in (3, 8, 128, 255):
            self.assertEqual(self.invoke(9, value), 0)
        self.assertEqual(self.invoke(9, 23), 1)
        self.card_.state_.javacard.begin()
        self.assertEqual(self.invoke(9, 31), 1)
        self.assertEqual(self.invoke(4), 31)
        self.card_.state_.javacard.abort()
        self.assertEqual(self.invoke(4), 23)

    def test_application_state_is_isolated_and_persistent(self):
        aid = self.card_.selectedAid()
        self.invoke(9, 23)
        self.card_.deselect()
        self.assertFalse(self.invoke(9, 15))
        self.card_.install(instance_aid=b"other", select=True)
        self.assertEqual(self.invoke(4), 7)
        self.card_.select(aid)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            self.card_.saveState(path)
            self.invoke(9, 31)
            self.card_.loadState(path)
        self.assertEqual(self.invoke(4), 23)
        self.card_.deselect()
        self.card_.uninstall(aid)
        self.assertNotIn(aid, self.card_.state_.javacard.application_states_)

    def test_vendor_method_matches_exact_signature(self):
        export = parseExport(exampleExport(token=6, methods=((7, 9, "echo", "(S)S"),)))
        provider = ExportAPI(export)
        with self.assertRaises(LoaderError):
            provider.bindStatic(
                "sample.Device", "echo", ("byte",), "short", lambda state, value: value
            )
        with self.assertRaises(LoaderError):
            provider.bindStatic("sample.Device", "echo", ("short",), "short", lambda state: 0)
        provider.bindStatic(
            "sample.Device", "echo", ("short",), "short", lambda state, value: value
        )
        registry = JavaCardRegistry(additional_providers=(provider,))
        method = registry.models_["f001020304@1.0:c6:t6:m7"]
        self.assertEqual(registry.invoke(self.card_.state_, method, None, (123,)), 123)
        with self.assertRaises(LoaderError):
            JavaCardRegistry(additional_providers=(provider, provider))

    def test_dsa_components_and_clear(self):
        state = self.card_.state_
        buffer = state.cap_heap.newArray("byte", 32)
        state.cap_heap.writeSlice(buffer, 0, bytes(range(32)))
        for kind, implementation, setter, getter in (
            (7, DSAPublicKey, DSAPublicKey.setY, DSAPublicKey.getY),
            (8, DSAPrivateKey, DSAPrivateKey.setX, DSAPrivateKey.getX),
        ):
            key = KeyBuilder.buildKey(state, kind, 512, 0)
            for write in (implementation.setG, implementation.setP, implementation.setQ):
                write(state, key, buffer, 1, 3)
            self.assertFalse(Key.isInitialized(state, key))
            setter(state, key, buffer, 4, 4)
            self.assertTrue(Key.isInitialized(state, key))
            state.javacard.begin()
            Key.clearKey(state, key)
            self.assertFalse(Key.isInitialized(state, key))
            state.javacard.abort()
            self.assertEqual(getter(state, key, buffer, 12), 4)
            self.assertEqual(
                byteValues(state, state.cap_heap.readSlice(buffer, 12, 4), "component"),
                bytes(range(4, 8)),
            )
            with self.assertRaises(CryptoException):
                implementation.setQ(state, key, buffer, 0, 21)
            Key.clearKey(state, key)
            with self.assertRaises(CryptoException) as caught:
                getter(state, key, buffer, 0)
            self.assertEqual(caught.exception.reason_, CryptoException.UNINITIALIZED_KEY)

    def test_seed_transient_and_persistent_storage(self):
        state = self.card_.state_
        buffer = state.cap_heap.newArray("byte", 32)
        state.cap_heap.writeSlice(buffer, 0, bytes(range(16)))
        keys = [KeyBuilder.buildKeyWithMemory(state, 10, event, 128, 0) for event in (0, 1, 2)]
        for key in keys:
            KoreanSEEDKey.setKey(state, key, buffer, 0)
        state.javacard.deselect()
        self.assertEqual([Key.isInitialized(state, key) for key in keys], [1, 1, 0])
        state.javacard.reset()
        self.assertEqual([Key.isInitialized(state, key) for key in keys], [1, 0, 0])
        self.assertEqual(KoreanSEEDKey.getKey(state, keys[0], buffer, 16), 16)
        self.assertEqual(
            byteValues(state, state.cap_heap.readSlice(buffer, 16, 16), "key"), bytes(range(16))
        )

    def test_unsupported_algorithms_are_explicit(self):
        for algorithm in (14, 32):
            with self.assertRaises(CryptoException) as caught:
                Signature.getInstance(self.card_.state_, algorithm, 0)
            self.assertEqual(caught.exception.reason_, CryptoException.NO_SUCH_ALGORITHM)
