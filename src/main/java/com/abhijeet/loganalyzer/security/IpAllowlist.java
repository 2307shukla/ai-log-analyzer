package com.abhijeet.loganalyzer.security;

import com.abhijeet.loganalyzer.service.IpClassifier;
import com.abhijeet.loganalyzer.service.IpSet;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** A workspace's allowed addresses: IPv4 addresses or CIDR ranges (/8 or narrower), or single IPv6 addresses. */
public final class IpAllowlist {

    public static final int MAX_ENTRIES = 50;

    private IpAllowlist() {
    }

    /** Checks and tidies the entries; throws IllegalArgumentException naming the first bad one. */
    public static List<String> normalise(String text) {
        List<String> out = new ArrayList<>();
        if (text == null) {
            return out;
        }
        for (String raw : text.split("[\\s,]+")) {
            String e = raw.trim();
            if (e.isEmpty()) {
                continue;
            }
            if (e.contains(":")) {
                if (!IpClassifier.isLiteral(e)) {
                    throw new IllegalArgumentException("'" + clip(e) + "' is not an IPv6 address (IPv6 ranges are not supported).");
                }
            } else if (IpSet.parse(e).ranges() != 1 || !e.matches("\\d{1,3}(\\.\\d{1,3}){3}(/\\d{1,2})?")) {
                throw new IllegalArgumentException("'" + clip(e) + "' is not an IPv4 address or a range of /8 or narrower.");
            }
            if (!out.contains(e)) {
                out.add(e);
            }
        }
        if (out.size() > MAX_ENTRIES) {
            throw new IllegalArgumentException("At most " + MAX_ENTRIES + " allowlist entries.");
        }
        return out;
    }

    /** An empty list allows everyone. */
    public static boolean allows(String list, String ip) {
        if (list == null || list.isBlank()) {
            return true;
        }
        if (ip == null) {
            return false;
        }
        StringBuilder v4 = new StringBuilder();
        Set<String> v6 = new HashSet<>();
        for (String e : list.split("[\\s,]+")) {
            if (e.contains(":")) {
                v6.add(canonical(e));
            } else {
                v4.append(e).append('\n');
            }
        }
        return ip.contains(":") ? v6.contains(canonical(ip)) : IpSet.parse(v4.toString()).contains(ip);
    }

    private static String canonical(String literal) {
        if (!IpClassifier.isLiteral(literal)) {
            return literal;
        }
        try {
            return InetAddress.getByName(literal).getHostAddress();
        } catch (Exception e) {
            return literal;
        }
    }

    private static String clip(String s) {
        return s.length() > 40 ? s.substring(0, 40) + "..." : s;
    }
}
