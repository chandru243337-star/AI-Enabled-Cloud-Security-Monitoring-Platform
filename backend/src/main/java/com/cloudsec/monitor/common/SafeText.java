package com.cloudsec.monitor.common;

public final class SafeText {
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
