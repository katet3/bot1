package jcvm_test;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;

/* Команды для проверки арифметики, перестановок стека и типов ссылок. */
public final class JCVMTest extends Applet {
    private static final byte ins_shift_left_ = 0x10;
    private static final byte ins_shift_right_ = 0x11;
    private static final byte ins_negate_ = 0x12;
    private static final byte ins_increment_ = 0x13;
    private static final byte ins_post_increment_ = 0x14;
    private static final byte ins_classify_ = 0x15;

    private JCVMTest() {
        register();
    }

    public static void install(byte[] install_data, short install_offset, byte install_length) {
        new JCVMTest();
    }

    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }
        byte[] buffer = apdu.getBuffer();
        short value = buffer[ISO7816.OFFSET_P1];
        short distance = buffer[ISO7816.OFFSET_P2];
        switch (buffer[ISO7816.OFFSET_INS]) {
            case ins_shift_left_:
                value = (short) (value << distance);
                break;
            case ins_shift_right_:
                value = (short) (value >>> distance);
                break;
            case ins_negate_:
                value = (short) -value;
                break;
            case ins_increment_:
                value += 300;
                break;
            case ins_post_increment_:
                buffer[0] = buffer[ISO7816.OFFSET_P1]++;
                buffer[1] = buffer[ISO7816.OFFSET_P1];
                apdu.setOutgoingAndSend((short) 0, (short) 2);
                return;
            case ins_classify_:
                if (value == 0) {
                    value = classify(null);
                } else if (value == 1) {
                    value = classify(buffer);
                } else {
                    value = classify(this);
                }
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
                return;
        }
        Util.setShort(buffer, (short) 0, value);
        apdu.setOutgoingAndSend((short) 0, (short) 2);
    }

    private static short classify(Object value) {
        if (value instanceof byte[]) {
            return 1;
        }
        if (value instanceof Applet) {
            return 2;
        }
        return 0;
    }
}
