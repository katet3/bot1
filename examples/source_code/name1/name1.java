/* Copyright(C) 2016 JavaCardOS Technologies Co., Ltd. All rights reserved. */
package name1;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacard.security.DESKey;
import javacard.security.Key;
import javacard.security.KeyBuilder;
import javacardx.crypto.Cipher;

/* Java Card DES example with a deliberately uninitialized two-key branch. */
public class name1 extends Applet {
    private static final byte ins_set_des_key_ = (byte) 0x20;
    private static final byte ins_set_des_icv_ = (byte) 0x21;
    private static final byte ins_do_des_cipher_ = (byte) 0x22;

    private byte des_key_length_;
    private byte[] des_key_;
    private byte[] initialization_vector_;

    private Cipher ecb_cipher_;
    private Cipher cbc_cipher_;

    private Key two_key_des_;
    private Key three_key_des_;

    public name1() {
        des_key_ = new byte[32];
        initialization_vector_ = new byte[8];
        des_key_length_ = 0;

        ecb_cipher_ = Cipher.getInstance(Cipher.ALG_DES_ECB_NOPAD, false);
        cbc_cipher_ = Cipher.getInstance(Cipher.ALG_DES_CBC_NOPAD, false);

        three_key_des_ = KeyBuilder.buildKey(
                KeyBuilder.TYPE_DES_TRANSIENT_DESELECT, KeyBuilder.LENGTH_DES3_3KEY, false);

        JCSystem.requestObjectDeletion();
    }

    public static void install(byte[] install_data, short install_offset, byte install_length) {
        new name1().register(install_data, (short) (install_offset + 1), install_data[install_offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }

        byte[] buffer = apdu.getBuffer();
        short data_length = apdu.setIncomingAndReceive();
        switch (buffer[ISO7816.OFFSET_INS]) {
            case ins_set_des_key_:
                setDesKey(apdu, data_length);
                break;
            case ins_set_des_icv_:
                setDesICV(apdu, data_length);
                break;
            case ins_do_des_cipher_:
                doDesCipher(apdu, data_length);
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }

    private void setDesKey(APDU apdu, short data_length) {
        byte[] buffer = apdu.getBuffer();
        byte key_length;
        switch (buffer[ISO7816.OFFSET_P1]) {
            case (byte) 0x01:
                if (data_length != 16) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                key_length = (byte) 16;
                break;
            case (byte) 0x02:
                if (data_length != 24) {
                    ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
                }
                key_length = (byte) 24;
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
                return;
        }

        JCSystem.beginTransaction();
        Util.arrayCopy(buffer, ISO7816.OFFSET_CDATA, des_key_, (short) 0, data_length);
        des_key_length_ = key_length;
        JCSystem.commitTransaction();
    }

    private void setDesICV(APDU apdu, short data_length) {
        if (data_length != 8) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }

        Util.arrayCopy(apdu.getBuffer(), ISO7816.OFFSET_CDATA, initialization_vector_, (short) 0, (short) 8);
    }

    private Key getDesKey() {
        Key selected_key = null;
        switch (des_key_length_) {
            case (byte) 16:
                selected_key = two_key_des_;
                break;
            case (byte) 24:
                selected_key = three_key_des_;
                break;
            default:
                ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
                break;
        }

        ((DESKey) selected_key).setKey(des_key_, (short) 0);
        return selected_key;
    }

    private void doDesCipher(APDU apdu, short data_length) {
        if (data_length <= 0 || data_length % 8 != 0) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }

        byte[] buffer = apdu.getBuffer();
        Key key = getDesKey();
        byte mode = buffer[ISO7816.OFFSET_P1] == (byte) 0x00 ? Cipher.MODE_ENCRYPT : Cipher.MODE_DECRYPT;
        Cipher cipher = buffer[ISO7816.OFFSET_P2] == (byte) 0x00 ? ecb_cipher_ : cbc_cipher_;

        if (cipher == cbc_cipher_) {
            cipher.init(key, mode, initialization_vector_, (short) 0, (short) 8);
        } else {
            cipher.init(key, mode);
        }

        cipher.doFinal(buffer, ISO7816.OFFSET_CDATA, data_length, buffer, (short) 0);
        apdu.setOutgoingAndSend((short) 0, data_length);
    }
}
