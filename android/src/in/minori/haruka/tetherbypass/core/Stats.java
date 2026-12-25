package in.minori.haruka.tetherbypass.core;

import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;

/** Thread-safe counters. "Up" is client to internet, "down" is internet to client. */
public final class Stats {
    final AtomicInteger tcpActive = new AtomicInteger();
    final AtomicInteger udpActive = new AtomicInteger();
    final AtomicLong tcpTotal = new AtomicLong();
    final AtomicLong udpTotal = new AtomicLong();
    final LongAdder bytesUp = new LongAdder();
    final LongAdder bytesDown = new LongAdder();

    public int activeTcpSessions() {
        return tcpActive.get();
    }

    public int activeUdpAssociations() {
        return udpActive.get();
    }

    public long totalTcpSessions() {
        return tcpTotal.get();
    }

    public long totalUdpAssociations() {
        return udpTotal.get();
    }

    public long bytesUp() {
        return bytesUp.sum();
    }

    public long bytesDown() {
        return bytesDown.sum();
    }

    @Override
    public String toString() {
        return "tcp=" + activeTcpSessions() + " (total " + totalTcpSessions() + ")"
                + " udp=" + activeUdpAssociations() + " (total " + totalUdpAssociations() + ")"
                + " up=" + bytesUp() + "B down=" + bytesDown() + "B";
    }
}
