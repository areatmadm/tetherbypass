package in.minori.haruka.tetherbypass;

import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.Date;
import java.util.Iterator;
import java.util.Locale;

/** Small thread-safe rolling log shared by the service and the activity. */
final class LogBuffer {
    private final int capacity;
    private final ArrayDeque<String> lines = new ArrayDeque<>();
    private final SimpleDateFormat clock = new SimpleDateFormat("HH:mm:ss", Locale.ROOT);
    private long version;

    LogBuffer(int capacity) {
        this.capacity = capacity;
    }

    synchronized void add(String line) {
        if (lines.size() >= capacity) {
            lines.removeFirst();
        }
        lines.addLast(clock.format(new Date()) + " " + line);
        version++;
    }

    /** Changes whenever a line is added; lets the UI skip redundant redraws. */
    synchronized long version() {
        return version;
    }

    /** The newest {@code max} lines, newest at the top so they are visible without scrolling. */
    synchronized String newestFirst(int max) {
        StringBuilder sb = new StringBuilder();
        Iterator<String> it = lines.descendingIterator();
        for (int i = 0; i < max && it.hasNext(); i++) {
            if (i > 0) {
                sb.append('\n');
            }
            sb.append(it.next());
        }
        return sb.toString();
    }
}
