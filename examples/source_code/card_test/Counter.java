package card_test;

import javacard.framework.Shareable;

interface Counter extends Shareable {
    short add(short amount);
    short owner();
    short read(byte[] data);
}
