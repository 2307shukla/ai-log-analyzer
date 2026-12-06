package com.abhijeet.loganalyzer.service;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * IPv4 addresses and CIDR ranges from a blocklist, held as sorted, merged ranges so a lookup is a
 * binary search. Lines that are comments, blank, IPv6 or malformed are skipped.
 */
public final class IpSet {

    private final long[] starts;
    private final long[] ends;

    private IpSet(long[] starts, long[] ends) {
        this.starts = starts;
        this.ends = ends;
    }

    public static IpSet parse(String text) {
        List<long[]> ranges = new ArrayList<>();
        for (String line : text.split("\\R")) {
            String entry = line.strip();
            int cut = indexOfAny(entry, "#;, \t");
            if (cut >= 0) {
                entry = entry.substring(0, cut);
            }
            if (entry.isEmpty()) {
                continue;
            }
            long[] range = range(entry);
            if (range != null) {
                ranges.add(range);
            }
        }
        ranges.sort((a, b) -> Long.compare(a[0], b[0]));
        List<long[]> merged = new ArrayList<>();
        for (long[] r : ranges) {
            if (!merged.isEmpty() && r[0] <= merged.get(merged.size() - 1)[1] + 1) {
                long[] last = merged.get(merged.size() - 1);
                last[1] = Math.max(last[1], r[1]);
            } else {
                merged.add(new long[]{r[0], r[1]});
            }
        }
        long[] s = new long[merged.size()];
        long[] e = new long[merged.size()];
        for (int i = 0; i < merged.size(); i++) {
            s[i] = merged.get(i)[0];
            e[i] = merged.get(i)[1];
        }
        return new IpSet(s, e);
    }

    public boolean contains(String ip) {
        long value = ipv4(ip);
        if (value < 0) {
            return false;
        }
        int i = Arrays.binarySearch(starts, value);
        if (i >= 0) {
            return true;
        }
        int before = -i - 2;
        return before >= 0 && value <= ends[before];
    }

    /** Ranges after merging. */
    public int ranges() {
        return starts.length;
    }

    /** Addresses covered, for display. */
    public long addresses() {
        long total = 0;
        for (int i = 0; i < starts.length; i++) {
            total += ends[i] - starts[i] + 1;
        }
        return total;
    }

    static long[] range(String entry) {
        int slash = entry.indexOf('/');
        String ip = slash < 0 ? entry : entry.substring(0, slash);
        long base = ipv4(ip);
        if (base < 0) {
            return null;
        }
        int bits = 32;
        if (slash >= 0) {
            try {
                bits = Integer.parseInt(entry.substring(slash + 1));
            } catch (NumberFormatException e) {
                return null;
            }
            if (bits < 8 || bits > 32) {
                return null; // a /0../7 entry would cover a huge part of the internet: treat as a mistake
            }
        }
        long mask = bits == 0 ? 0 : (0xFFFFFFFFL << (32 - bits)) & 0xFFFFFFFFL;
        long start = base & mask;
        return new long[]{start, start | (~mask & 0xFFFFFFFFL)};
    }

    /** The address as an unsigned 32-bit number, or -1 when it is not a dotted IPv4 address. */
    static long ipv4(String ip) {
        if (ip == null) {
            return -1;
        }
        String[] parts = ip.trim().split("\\.", -1);
        if (parts.length != 4) {
            return -1;
        }
        long value = 0;
        for (String p : parts) {
            if (p.isEmpty() || p.length() > 3 || !p.chars().allMatch(Character::isDigit)) {
                return -1;
            }
            int octet = Integer.parseInt(p);
            if (octet > 255) {
                return -1;
            }
            value = (value << 8) | octet;
        }
        return value;
    }

    private static int indexOfAny(String s, String chars) {
        for (int i = 0; i < s.length(); i++) {
            if (chars.indexOf(s.charAt(i)) >= 0) {
                return i;
            }
        }
        return -1;
    }
}
