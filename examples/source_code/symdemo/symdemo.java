package symdemo;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;

/* Java Card demonstration of three independent short APDU commands. */
public final class symdemo extends Applet {
    private static final byte cla_demo_ = (byte) 0x80;
    private static final byte ins_rare_ = (byte) 0x10;
    private static final byte ins_overflow_ = (byte) 0x20;
    private static final byte ins_impossible_ = (byte) 0x30;

    private static final short start_balance_ = (short) 30000;
    private static final short balance_limit_ = (short) 32000;
    private static final short max_amount_ = (short) 10000;

    private symdemo() {
    }

    public static void install(byte[] install_data, short install_offset, byte install_length) {
        symdemo applet = new symdemo();
        applet.register(install_data, (short) (install_offset + 1), install_data[install_offset]);
    }

    public void process(APDU apdu) {
        if (selectingApplet()) {
            return;
        }

        byte[] buffer = apdu.getBuffer();
        if (buffer[ISO7816.OFFSET_CLA] != cla_demo_) {
            ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
        }
        if (buffer[ISO7816.OFFSET_P1] != (byte) 0
                || buffer[ISO7816.OFFSET_P2] != (byte) 0) {
            ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
        }

        switch (buffer[ISO7816.OFFSET_INS]) {
            case ins_rare_:
                receiveExact(apdu, (short) 8);
                runRare(apdu);
                return;
            case ins_overflow_:
                receiveExact(apdu, (short) 2);
                runOverflow(apdu);
                return;
            case ins_impossible_:
                receiveExact(apdu, (short) 2);
                runImpossible(apdu);
                return;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
    }

    private void receiveExact(APDU apdu, short expected_length) {
        byte[] buffer = apdu.getBuffer();
        short command_length = (short) (buffer[ISO7816.OFFSET_LC] & 0x00FF);
        if (command_length != expected_length) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        short received_length = apdu.setIncomingAndReceive();
        if (received_length != expected_length) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
    }

    private void runRare(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        short byte_1 = (short) (buffer[5] & 0x00FF);
        short byte_2 = (short) (buffer[6] & 0x00FF);
        short byte_3 = (short) (buffer[7] & 0x00FF);
        short byte_4 = (short) (buffer[8] & 0x00FF);
        short byte_5 = (short) (buffer[9] & 0x00FF);
        short byte_6 = (short) (buffer[10] & 0x00FF);
        short byte_7 = (short) (buffer[11] & 0x00FF);
        short byte_8 = (short) (buffer[12] & 0x00FF);

        if ((short) (byte_1 + byte_2) != (short) 220) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        if ((short) (byte_2 ^ byte_3) != (short) 0x0058) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        if ((short) (byte_3 + byte_4) != (short) 303) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        if ((short) (byte_4 ^ byte_5) != (short) 0x00DB) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        if ((short) (byte_5 + byte_6) != (short) 253) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        if ((short) (byte_6 ^ byte_7) != (short) 0x00B6) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        if ((short) (byte_7 + byte_8) != (short) 221) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        if ((short) (byte_1 ^ byte_8) != (short) 0x002C) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        if ((short) (byte_1 + byte_2 + byte_3 + byte_4
                + byte_5 + byte_6 + byte_7 + byte_8) != (short) 997) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        targetRare(apdu);
    }

    /* Demonstrates signed short overflow before the balance limit check. */
    private void runOverflow(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        short high = (short) (buffer[5] & 0x00FF);
        short low = (short) (buffer[6] & 0x00FF);
        short amount = (short) ((short) (high * (short) 256) + low);
        if (amount <= (short) 0 || amount > max_amount_) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }

        short proposed_balance = (short) (start_balance_ + amount);
        if (proposed_balance > balance_limit_) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        if (proposed_balance < (short) 0) {
            targetOverflow(apdu);
            return;
        }
        sendResult(apdu, ins_overflow_, (byte) 0x00);
    }

    private void runImpossible(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        short first_byte = (short) (buffer[5] & 0x00FF);
        short second_byte = (short) (buffer[6] & 0x00FF);

        if ((short) (first_byte + second_byte) != (short) 300) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        if ((short) (first_byte ^ second_byte) != (short) 0x008A) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        if ((short) (first_byte & second_byte) != (short) 0x0041) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        targetImpossible(apdu);
    }

    private void targetRare(APDU apdu) {
        sendResult(apdu, ins_rare_, (byte) 0x01);
    }

    private void targetOverflow(APDU apdu) {
        sendResult(apdu, ins_overflow_, (byte) 0x01);
    }

    private void targetImpossible(APDU apdu) {
        sendResult(apdu, ins_impossible_, (byte) 0x01);
    }

    private void sendResult(APDU apdu, byte scenario, byte outcome) {
        byte[] buffer = apdu.getBuffer();
        buffer[0] = scenario;
        buffer[1] = outcome;
        apdu.setOutgoingAndSend((short) 0, (short) 2);
    }
}
