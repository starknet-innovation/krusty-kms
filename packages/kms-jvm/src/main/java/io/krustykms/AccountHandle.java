package io.krustykms;

public final class AccountHandle {
    private final long low;
    private final long high;

    AccountHandle(long low, long high) {
        this.low = low;
        this.high = high;
    }

    long low() {
        return low;
    }

    long high() {
        return high;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof AccountHandle)) return false;
        AccountHandle other = (AccountHandle) o;
        return low == other.low && high == other.high;
    }

    @Override
    public int hashCode() {
        return 31 * Long.hashCode(low) + Long.hashCode(high);
    }

    @Override
    public String toString() {
        return "AccountHandle(<opaque>)";
    }
}
