package card_test;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Shareable;

public final class CounterApplet extends CardApplet implements Counter {
    private short total_;
    private AID client_;

    private CounterApplet(byte initial) {
        total_ = initial;
        register();
    }

    public static void install(byte[] data, short offset, byte length) {
        short control = (short) (offset + 1 + data[offset]);
        short parameters = (short) (control + 1 + data[control]);
        if (data[parameters] != 1) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        new CounterApplet(data[(short) (parameters + 1)]);
    }

    public boolean select() {
        return total_ >= 0 && super.select();
    }

    public Shareable getShareableInterfaceObject(AID client, byte parameter) {
        if (client == null || parameter != 1) {
            return null;
        }
        client_ = client;
        return this;
    }

    public short add(short amount) {
        if (amount < 0) {
            ISOException.throwIt(ISO7816.SW_WRONG_DATA);
        }
        total_ += amount;
        return total_;
    }

    public short owner() {
        if (JCSystem.getAID() == client_) {
            return -1;
        }
        return (short) (JCSystem.getPreviousContextAID() == client_ ? 1 : 0);
    }

    public short read(byte[] data) {
        return data[0];
    }

    public void process(APDU apdu) {
        if (handleCommon(apdu)) {
            return;
        }
        if (apdu.getBuffer()[ISO7816.OFFSET_INS] != 0x20) {
            ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
        }
        sendShort(apdu, total_);
    }
}
