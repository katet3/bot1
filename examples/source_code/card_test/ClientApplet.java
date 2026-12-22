package card_test;

import javacard.framework.AID;
import javacard.framework.APDU;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.Util;
import javacardx.apdu.ExtendedLength;

public final class ClientApplet extends CardApplet implements ExtendedLength {
    private final byte[] server_;
    private final byte[] payload_;

    private ClientApplet(byte[] data, short offset, byte length) {
        server_ = new byte[length];
        Util.arrayCopyNonAtomic(data, offset, server_, (short) 0, length);
        payload_ = new byte[600];
        register();
    }

    public static void install(byte[] data, short offset, byte length) {
        short control = (short) (offset + 1 + data[offset]);
        short parameters = (short) (control + 1 + data[control]);
        new ClientApplet(data, (short) (parameters + 1), data[parameters]);
    }

    private void echo(APDU apdu) {
        byte[] buffer = apdu.getBuffer();
        short count = apdu.setIncomingAndReceive();
        short length = apdu.getIncomingLength();
        short start = apdu.getOffsetCdata();
        if (length > payload_.length) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        short written = 0;
        while (written < length) {
            if (count == 0) {
                ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
            }
            written = Util.arrayCopyNonAtomic(buffer, start, payload_, written, count);
            if (written < length) {
                count = apdu.receiveBytes(start);
            }
        }
        if (apdu.setOutgoing() < length) {
            ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
        }
        apdu.setOutgoingLength(length);
        apdu.sendBytesLong(payload_, (short) 0, length);
    }

    public void process(APDU apdu) {
        if (handleCommon(apdu)) {
            return;
        }
        byte[] buffer = apdu.getBuffer();
        byte instruction = buffer[ISO7816.OFFSET_INS];
        if (instruction == 0x30) {
            echo(apdu);
            return;
        }
        AID server = JCSystem.lookupAID(server_, (short) 0, (byte) server_.length);
        if (server == null) {
            ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
        }
        Counter counter = (Counter) JCSystem.getAppletShareableInterfaceObject(
            server, buffer[ISO7816.OFFSET_P2]);
        if (counter == null) {
            ISOException.throwIt(ISO7816.SW_CONDITIONS_NOT_SATISFIED);
        }
        short result;
        switch (instruction) {
            case 0x21:
                try {
                    result = counter.add(buffer[ISO7816.OFFSET_P1]);
                } catch (ISOException error) {
                    result = (short) (JCSystem.getAID() == server ? -1 : -2);
                }
                break;
            case 0x22:
                result = counter.owner();
                break;
            case 0x23:
                try {
                    result = counter.read(server_);
                } catch (SecurityException error) {
                    result = 0x1234;
                }
                break;
            default:
                ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
                return;
        }
        sendShort(apdu, result);
    }
}
