package com.cloudsec.monitor.reports;

import java.util.List;

/**
 * RFC-4180 CSV exporter with spreadsheet formula-injection protection.
 * Any cell starting with =, +, -, @, \t, or \r is prefixed with a single quote (').
 */
public final class CsvExporter {

    private CsvExporter() {}

    public static String escapeCell(String raw) {
        if (raw == null) return "";
        String s = raw;
        if (!s.isEmpty()) {
            char first = s.charAt(0);
            if (first == '=' || first == '+' || first == '-' || first == '@' || first == '\t' || first == '\r') {
                s = "'" + s;
            }
        }
        if (s.matches("(?s).*[\\n\\r][=+\\-@\\t\\r].*")) {
            s = "'" + s;
        }
        boolean needsQuotes = s.contains(",") || s.contains("\"") || s.contains("\n") || s.contains("\r");
        if (needsQuotes) {
            return "\"" + s.replace("\"", "\"\"") + "\"";
        }
        return s;
    }

    public static String toCsv(List<String> headers, List<List<String>> rows) {
        StringBuilder sb = new StringBuilder();
        sb.append(String.join(",", headers.stream().map(CsvExporter::escapeCell).toList())).append("\r\n");
        for (List<String> row : rows) {
            sb.append(String.join(",", row.stream().map(CsvExporter::escapeCell).toList())).append("\r\n");
        }
        return sb.toString();
    }
}
