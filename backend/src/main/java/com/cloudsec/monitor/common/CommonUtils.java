package com.cloudsec.monitor.common;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.regex.Pattern;

public final class CommonUtils {
    private CommonUtils() {}

    public static final class HashUtils {
        private HashUtils() {}

        public static String sha256(String input) {
            if (input == null) {
                return "";
            }
            try {
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                byte[] encodedhash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
                StringBuilder hexString = new StringBuilder(2 * encodedhash.length);
                for (byte b : encodedhash) {
                    String hex = Integer.toHexString(0xff & b);
                    if (hex.length() == 1) {
                        hexString.append('0');
                    }
                    hexString.append(hex);
                }
                return hexString.toString();
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException("SHA-256 algorithm not available", e);
            }
        }
    }

    public static final class SafeText {
        private SafeText() {}

        /**
         * Strips carriage return and line feed characters to prevent log injection / CRLF attacks.
         * Also trims leading/trailing whitespace.
         */
        public static String sanitise(String input) {
            if (input == null) {
                return "";
            }
            return input.replace("\r", " ")
                        .replace("\n", " ")
                        .replaceAll("\\s+", " ")
                        .trim();
        }

        /**
         * Truncates text to max length with ellipsis if exceeded, safely sanitised.
         */
        public static String truncate(String input, int maxLength) {
            String clean = sanitise(input);
            if (clean.length() <= maxLength) {
                return clean;
            }
            return clean.substring(0, Math.max(0, maxLength - 3)) + "...";
        }
    }

    public static final class IpUtils {
        private static final Pattern IPV4_PATTERN = Pattern.compile(
                "^((25[0-5]|2[0-4]\\d|1\\d{2}|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d{2}|[1-9]?\\d)$"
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
         */
        public static boolean isPrivate(String ip) {
            if (ip == null || ip.isBlank()) {
                return false;
            }
            String clean = ip.trim();

            if (clean.toLowerCase().startsWith("::ffff:")) {
                String potentialIpv4 = clean.substring(7);
                if (isValidIpv4(potentialIpv4)) {
                    return isPrivate(potentialIpv4);
                }
            }

            if (isValidIpv4(clean)) {
                String[] parts = clean.split("\\.");
                int octet1 = Integer.parseInt(parts[0]);
                int octet2 = Integer.parseInt(parts[1]);

                if (octet1 == 10) return true;
                if (octet1 == 127) return true;
                if (octet1 == 172 && octet2 >= 16 && octet2 <= 31) return true;
                if (octet1 == 192 && octet2 == 168) return true;
                if (octet1 == 169 && octet2 == 254) return true;

                return false;
            }

            if (!isValidIpv6(clean)) {
                return false;
            }

            String lower = clean.toLowerCase();
            if (lower.equals("::1")) {
                return true;
            }

            String firstHextetStr = lower.split(":")[0];
            if (firstHextetStr.isEmpty() && lower.startsWith("::")) {
                return false;
            }
            try {
                int h1 = Integer.parseInt(firstHextetStr, 16);
                if ((h1 & 0xFE00) == 0xFC00) {
                    return true;
                }
                if ((h1 & 0xFFC0) == 0xFE80) {
                    return true;
                }
            } catch (NumberFormatException ignored) {}

            return false;
        }
    }
}
