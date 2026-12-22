package io.krustykms;

/** A Starknet L1 signature scheme. {@link #tag()} is its tag on the wire. */
public enum L1Scheme {
    SLH_DSA_SHA2_128S(1),
    SLH_BLAKE2S_128S(2),
    SLH_BLAKE2S_128F(3),
    SLH_DSA_SHA2_128F(4);

    private final int tag;

    L1Scheme(int tag) {
        this.tag = tag;
    }

    public int tag() {
        return tag;
    }
}
