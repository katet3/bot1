package card_test;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.JCSystem;
import javacard.framework.MultiSelectable;
import javacard.framework.Util;

public abstract class CardApplet extends Applet implements MultiSelectable {
    private byte selections_;
    private byte deselections_;
    private byte[] transient_;

    CardApplet() {
        transient_ = JCSystem.makeTransientByteArray((short) 1, JCSystem.CLEAR_ON_DESELECT);
    }

    public boolean select() {
        selections_++;
        return true;
    }

    public boolean select(boolean already_active) {
        selections_ += already_active ? 3 : 2;
        return true;
    }

    public void deselect() {
        deselections_++;
    }

    public void deselect(boolean still_active) {
        deselections_ += still_active ? 3 : 2;
    }

    final void sendShort(APDU apdu, short value) {
        Util.setShort(apdu.getBuffer(), (short) 0, value);
        apdu.setOutgoingAndSend((short) 0, (short) 2);
    }

    final boolean handleCommon(APDU apdu) {
        if (selectingApplet()) {
            return true;
        }
        byte[] buffer = apdu.getBuffer();
        switch (buffer[ISO7816.OFFSET_INS]) {
            case 0x10:
                buffer[0] = selections_;
                buffer[1] = deselections_;
                buffer[2] = JCSystem.getAssignedChannel();
                buffer[3] = APDU.getCLAChannel();
                buffer[4] = transient_[0]++;
                apdu.setOutgoingAndSend((short) 0, (short) 5);
                return true;
            case 0x11:
                byte length = JCSystem.getAID().getBytes(buffer, (short) 0);
                apdu.setOutgoingAndSend((short) 0, length);
                return true;
            default:
                return false;
        }
    }
}
