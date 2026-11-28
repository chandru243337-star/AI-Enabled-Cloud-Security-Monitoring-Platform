package com.cloudsec.monitor.common;

import java.util.regex.Pattern;

public final class IpUtils {
    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "^((25[0-5]|(2[0-4]|1\\d|[1-9]|)\\d)\\.?\\b){4}$"
    );

    private static final Pattern IPV6_PATTERN = Pattern.compile(
            "^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$|" +
            "^(([0-9a-fA-F]{1,4}:){1,7}|:):((:[0-9a-fA-F]{1,4}){1,7}|:)$"
    );

    private IpUtils() {}

    public static boolean isValidIp(String ip) {
        if (ip == null || ip.isBlank()) {
            return false;
        }
        String trimmed = ip.trim();
        return isValidIpv4(trimmed) || isValidIpv6(trimmed);
    }

    public static boolean isValidIpv4(String ip) {
        return ip != null && IPV4_PATTERN.matcher(ip.trim()).matches();
    }

    public static boolean isValidIpv6(String ip) {
        return ip != null && IPV6_PATTERN.matcher(ip.trim()).matches();
    }

    /**
     * Checks if an IP is within private/internal ranges without calling DNS (never uses InetAddress.getByName).
     * Private ranges covered:
     * - 10.0.0.0/8
     * - 172.16.0.0/12
     * - 192.168.0.0/16
     * - 127.0.0.0/8 (Loopback)
     * - 169.254.0.0/16 (Link-Local)
     * - IPv6 loopback (::1) and Unique Local Address (fc00::/7 / fd00::/8)
     */
    public static boolean isPrivate(String ip) {
        if (!isValidIp(ip)) {
            return false;
        }
        String clean = ip.trim();
        if (isValidIpv4(clean)) {
            String[] parts = clean.split("\\.");
            int octet1 = Integer.parseInt(parts[0]);
            int octet2 = Integer.parseInt(parts[1]);

            // 10.0.0.0/8
            if (octet1 == 10) return true;
            // 127.0.0.0/8
            if (octet1 == 127) return true;
            // 172.16.0.0/12
            if (octet1 == 172 && octet2 >= 16 && octet2 <= 31) return true;
            // 192.168.0.0/16
            if (octet1 == 192 && octet2 == 168) return true;
            // 169.254.0.0/16
            if (octet1 == 169 && octet2 == 254) return true;

            return false;
        }

        // IPv6 checks
        String lower = clean.toLowerCase();
        return lower.equals("::1") || lower.startsWith("fc") || lower.startsWith("fd") || lower.startsWith("fe80:");
    }
}
