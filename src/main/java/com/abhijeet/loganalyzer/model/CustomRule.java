package com.abhijeet.loganalyzer.model;

import java.util.Locale;

/**
 * A detection rule a team writes for itself: "match events where FIELD OPERATOR VALUE, and raise a
 * finding when at least THRESHOLD of them happen (per address or account, within WINDOW minutes)".
 *
 * @param windowMinutes 0 means the whole log
 */
public record CustomRule(
        long id,
        String name,
        String description,
        Severity severity,
        Field field,
        Operator operator,
        String value,
        int threshold,
        GroupBy groupBy,
        int windowMinutes,
        String mitre,
        String recommendation,
        boolean enabled,
        int version
) {

    public static final int MAX_VALUE = 300;
    public static final int MAX_THRESHOLD = 100_000;
    public static final int MAX_WINDOW_MINUTES = 7 * 24 * 60;

    /** The part of an event a rule looks at. */
    public enum Field {
        RAW, PATH, IP, USER, USER_AGENT, STATUS, LEVEL, CATEGORY, DETAIL, METHOD;

        public String of(LogEvent e) {
            return switch (this) {
                case RAW -> e.raw();
                case PATH -> e.path();
                case IP -> e.ip();
                case USER -> e.user();
                case USER_AGENT -> e.userAgent();
                case STATUS -> e.status() == null ? null : String.valueOf(e.status());
                case LEVEL -> e.level();
                case CATEGORY -> e.category();
                case DETAIL -> e.detail();
                case METHOD -> e.method();
            };
        }
    }

    public enum Operator { CONTAINS, EQUALS, STARTS_WITH, REGEX, AT_LEAST }

    public enum GroupBy { NONE, IP, USER }

    public static <E extends Enum<E>> E parse(Class<E> type, String value, String what) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(what + " is required.");
        }
        try {
            return Enum.valueOf(type, value.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Unknown " + what + " '" + value + "'.");
        }
    }
}
