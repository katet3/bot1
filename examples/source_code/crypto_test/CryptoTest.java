package crypto_test;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;
import javacard.security.AESKey;
import javacard.security.Key;
import javacard.security.KeyBuilder;
import javacard.security.MessageDigest;
import javacard.security.RandomData;
import javacardx.crypto.Cipher;

/* Учебный апплет для проверки моделей на открытых тестовых векторах. */
public final class CryptoTest extends Applet {
    private static final byte ins_set_key_ = 0x10;
    private static final byte ins_cipher_ = 0x11;
    private static final byte ins_clear_key_ = 0x12;
    private static final byte ins_key_info_ = 0x13;
    private static final byte ins_digest_update_ = 0x20;
    private static final byte ins_digest_final_ = 0x21;
    private static final byte ins_digest_reset_ = 0x22;
    private static final byte ins_random_ = 0x30;
    private static final short output_offset_ = 64;
    private static final short block_size_ = 16;

    private final Key key_;
    private final Cipher cipher_;
    private final MessageDigest digest_;
    private final RandomData random_;

    public static void install(byte[] install_data, short install_offset, byte install_length) {
        new CryptoTest();
    }

    private CryptoTest() {
        key_ = KeyBuilder.buildKey(KeyBuilder.TYPE_AES_TRANSIENT_DESELECT, KeyBuilder.LENGTH_AES_128, false);
        cipher_ = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD, false);
        digest_ = MessageDigest.getInstance(MessageDigest.ALG_SHA_256, false);
        random_ = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
        register();
    }

    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }
        byte[] buffer = apdu.getBuffer();
        if (buffer[ISO7816.OFFSET_CLA] != (byte) 0x80) {
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        }
        switch (buffer[ISO7816.OFFSET_INS]) {
            case ins_set_key_:
                if (receiveData(apdu) != block_size_) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                ((AESKey) key_).setKey(buffer, ISO7816.OFFSET_CDATA);
                break;
            case ins_cipher_:
                processCipher(apdu, buffer);
                break;
            case ins_clear_key_:
                key_.clearKey();
                break;
            case ins_key_info_:
                buffer[0] = key_.getType();
                Util.setShort(buffer, (short) 1, key_.getSize());
                buffer[3] = key_.isInitialized() ? (byte) 1 : (byte) 0;
                apdu.setOutgoingAndSend((short) 0, (short) 4);
                break;
            case ins_digest_update_:
                digest_.update(buffer, ISO7816.OFFSET_CDATA, receiveData(apdu));
                break;
            case ins_digest_final_:
                short length = receiveData(apdu);
                short written = digest_.doFinal(buffer, ISO7816.OFFSET_CDATA, length, buffer, (short) 0);
                apdu.setOutgoingAndSend((short) 0, written);
                break;
            case ins_digest_reset_:
                digest_.reset();
                break;
            case ins_random_:
                random_.generateData(buffer, (short) 0, block_size_);
                apdu.setOutgoingAndSend((short) 0, block_size_);
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }

    private short receiveData(APDU apdu) {
        short received = apdu.setIncomingAndReceive();
        if (received != apdu.getIncomingLength()) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        return received;
    }

    private void processCipher(APDU apdu, byte[] buffer) {
        if (!key_.isInitialized()) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        byte mode = buffer[ISO7816.OFFSET_P1];
        if (mode != Cipher.MODE_ENCRYPT && mode != Cipher.MODE_DECRYPT) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }
        if (receiveData(apdu) != 3 * block_size_) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        cipher_.init(key_, mode, buffer, ISO7816.OFFSET_CDATA, block_size_);
        short start = (short) (ISO7816.OFFSET_CDATA + block_size_);
        short first_length = 19;
        short written = cipher_.update(buffer, start, first_length, buffer, output_offset_);
        written += cipher_.doFinal(buffer, (short) (start + first_length),
            (short) (2 * block_size_ - first_length), buffer, (short) (output_offset_ + written));
        apdu.setOutgoingAndSend(output_offset_, written);
    }
}
