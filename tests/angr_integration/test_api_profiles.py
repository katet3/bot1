import unittest
from unittest.mock import patch

from src.angr_integration import DependencyError, LoaderError
from src.angr_integration.javacard_api import Name1API, SymDemoAPI, createProfile
from src.angr_integration.javacard_api.crypto import Cipher
from src.angr_integration.javacard_api.framework import APDU, Applet, ISOException


class JavaCardProfileTests(unittest.TestCase):
    def test_profile_selection_is_explicit(self):
        self.assertIsNone(createProfile(None))
        self.assertIsInstance(createProfile("name1"), Name1API)
        self.assertIsInstance(createProfile("symdemo"), SymDemoAPI)
        with self.assertRaisesRegex(LoaderError, "Unknown Java Card API profile"):
            createProfile("unknown")

    def test_profiles_share_framework_handlers_with_distinct_package_versions(self):
        name1 = Name1API()
        symdemo = SymDemoAPI()
        self.assertEqual(len(name1.models_), 17)
        self.assertEqual(len(symdemo.models_), 7)
        self.assertTrue(name1.models_.keys().isdisjoint(symdemo.models_))
        for key, model in symdemo.models_.items():
            with self.subTest(key=key):
                self.assertTrue(key.startswith("a0000000620101@1.6:"))
                self.assertIs(model.handler, name1.models_[key.replace("@1.6:", "@1.5:")].handler)
        self.assertEqual(
            {model.handler for model in symdemo.models_.values()},
            {
                Applet.initialize,
                Applet.selectingApplet,
                Applet.register,
                APDU.getBuffer,
                APDU.setIncomingAndReceive,
                APDU.setOutgoingAndSend,
                ISOException.throwIt,
            },
        )

    def test_symdemo_does_not_require_des(self):
        with patch(
            "src.angr_integration.javacard_api.profiles.import_module", side_effect=ImportError
        ):
            profile = createProfile("symdemo")
            self.assertEqual(
                {item.name for item in profile.classes_}, {APDU.class_name_, Applet.class_name_}
            )
            with self.assertRaises(DependencyError):
                createProfile("name1")

    def test_cipher_overloads_keep_separate_signatures(self):
        models = Name1API().models_
        short_form = models["a0000000620201@1.5:c1:t3:m3"]
        with_vector = models["a0000000620201@1.5:c1:t3:m4"]
        self.assertIs(short_form.handler, Cipher.init)
        self.assertIs(with_vector.handler, Cipher.init)
        self.assertEqual(short_form.params, ("javacard.security.Key", "byte"))
        self.assertEqual(with_vector.params, short_form.params + ("byte[]", "short", "short"))

    def test_duplicate_token_cannot_replace_existing_handler(self):
        profile = SymDemoAPI()
        key = "a0000000620101@1.6:c10:t3:m1"
        with self.assertRaisesRegex(LoaderError, "Duplicate Java Card API binding"):
            profile.bind(
                "a0000000620101@1.6",
                (10, 3, 1),
                APDU.class_name_,
                "setIncomingAndReceive",
                (),
                "short",
                APDU.setIncomingAndReceive,
            )
        self.assertIs(profile.models_[key].handler, APDU.getBuffer)

    def test_profiles_keep_independent_registries(self):
        first = SymDemoAPI()
        second = SymDemoAPI()
        first.bind(
            "example@1.0", (1, 3, 1), APDU.class_name_, "getBuffer", (), "byte[]", APDU.getBuffer
        )
        self.assertNotIn("example@1.0:c1:t3:m1", second.models_)
