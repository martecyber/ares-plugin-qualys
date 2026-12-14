package com.martecyber.plugins.qualys;

/** Shared text/port helpers for the Qualys parsers. */
final class QualysText {
    private QualysText() {}

    /** The finding's description followed by its solution, the layout the other scanner importers use. */
    static String describe(String description, String solution) {
        StringBuilder sb = new StringBuilder();
        if (description != null && !description.isBlank()) sb.append(description.trim());
        if (solution != null && !solution.isBlank()) {
            if (sb.length() > 0) sb.append("\n\n");
            sb.append("Solution: ").append(solution.trim());
        }
        return sb.length() == 0 ? null : sb.toString();
    }

    /** A real network port, or null when Qualys reports none ("general", blank, 0). */
    static Integer parsePort(String port) {
        if (port == null) return null;
        try {
            int n = Integer.parseInt(port.trim());
            return n > 0 && n <= 65535 ? n : null;
        } catch (NumberFormatException e) { return null; }
    }
}
