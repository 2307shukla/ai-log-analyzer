package com.abhijeet.loganalyzer.service;

import com.abhijeet.loganalyzer.model.CustomRule;
import com.abhijeet.loganalyzer.model.Finding;
import com.abhijeet.loganalyzer.model.LogEvent;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Runs a team's own detection rules over parsed events. Rules are data, written by users, so the
 * engine guards against the two ways a rule can hurt the server: a regular expression that takes
 * exponential time (each rule has a time budget) and a huge line (only the first part is matched).
 */
public final class CustomRuleEngine {

    /** Time one rule may spend matching, across all events. */
    static final long BUDGET_NANOS = 250_000_000L;
    /** Characters of a field that are matched. */
    static final int MAX_FIELD = 4_000;

    private CustomRuleEngine() {
    }

    /** What a rule matched: the finding it raises (or null when under the threshold) and the counts. */
    public record Result(Finding finding, int matched, int peak, boolean timedOut) {
    }

    public static List<Finding> evaluate(List<LogEvent> events, List<CustomRule> rules) {
        List<Finding> findings = new ArrayList<>();
        for (CustomRule rule : rules) {
            if (rule.enabled()) {
                Finding f = run(events, rule).finding();
                if (f != null) {
                    findings.add(f);
                }
            }
        }
        return findings;
    }

    /** Runs one rule (enabled or not), as the rule builder's "test" button does. */
    public static Result run(List<LogEvent> events, CustomRule rule) {
        Predicate<CharSequence> matcher = matcher(rule.operator(), rule.value());
        long deadline = System.nanoTime() + BUDGET_NANOS;
        List<LogEvent> hits = new ArrayList<>();
        try {
            for (LogEvent e : events) {
                String value = rule.field().of(e);
                if (value != null && matcher.test(new Budgeted(clip(value), deadline))) {
                    hits.add(e);
                }
            }
        } catch (TimeBudgetExceeded | StackOverflowError tooExpensive) {
            // Java's regex engine recurses on alternations like (a|aa)+, so a long line can overflow the
            // stack before the time budget runs out. Both mean the rule is too expensive: stop it.
            return new Result(null, hits.size(), 0, true);
        }

        Map<String, List<LogEvent>> groups = new LinkedHashMap<>();
        for (LogEvent e : hits) {
            String key = switch (rule.groupBy()) {
                case NONE -> "";
                case IP -> e.ip();
                case USER -> e.user();
            };
            if (key != null) {
                groups.computeIfAbsent(key, k -> new ArrayList<>()).add(e);
            }
        }

        int peak = 0;
        int counted = 0;
        List<String> evidence = new ArrayList<>();
        List<String> firing = new ArrayList<>();
        for (Map.Entry<String, List<LogEvent>> group : groups.entrySet()) {
            int best = peakCount(group.getValue(), rule.windowMinutes());
            peak = Math.max(peak, best);
            if (best >= rule.threshold()) {
                firing.add(group.getKey());
                counted += group.getValue().size();
                for (LogEvent e : group.getValue()) {
                    if (evidence.size() < 5) {
                        evidence.add(FindingDetector.clip(e.raw() == null ? "" : e.raw()));
                    }
                }
            }
        }
        if (firing.isEmpty()) {
            return new Result(null, hits.size(), peak, false);
        }
        return new Result(new Finding(
                "CUSTOM_" + rule.id(),
                rule.name(),
                rule.severity(),
                blankToNull(rule.mitre()),
                counted,
                description(rule, firing, counted),
                FindingDetector.top(evidence),
                rule.recommendation() == null || rule.recommendation().isBlank()
                        ? "Review the matching events; this rule was written by your team."
                        : rule.recommendation()),
                hits.size(), peak, false);
    }

    /** Checks a rule before it is saved. Returns a message for the user, or null when it is valid. */
    public static String problem(CustomRule rule) {
        if (rule.name() == null || rule.name().isBlank() || rule.name().length() > 80) {
            return "Give the rule a name of up to 80 characters.";
        }
        if (rule.value() == null || rule.value().isEmpty() || rule.value().length() > CustomRule.MAX_VALUE) {
            return "The value to match must be 1 to " + CustomRule.MAX_VALUE + " characters.";
        }
        if (rule.threshold() < 1 || rule.threshold() > CustomRule.MAX_THRESHOLD) {
            return "threshold must be between 1 and " + CustomRule.MAX_THRESHOLD + ".";
        }
        if (rule.windowMinutes() < 0 || rule.windowMinutes() > CustomRule.MAX_WINDOW_MINUTES) {
            return "windowMinutes must be between 0 (whole log) and " + CustomRule.MAX_WINDOW_MINUTES + ".";
        }
        if (rule.description() != null && rule.description().length() > 500) {
            return "description can be at most 500 characters.";
        }
        if (rule.recommendation() != null && rule.recommendation().length() > 500) {
            return "recommendation can be at most 500 characters.";
        }
        if (rule.mitre() != null && rule.mitre().length() > 120) {
            return "mitre can be at most 120 characters, e.g. \"T1110 Brute Force\".";
        }
        if (rule.mitre() != null && !rule.mitre().isBlank() && !rule.mitre().trim().matches("T\\d{4}(\\.\\d{3})?\\b.*")) {
            return "mitre must start with a technique id such as T1110 or T1110.001.";
        }
        if (rule.operator() == CustomRule.Operator.AT_LEAST && !rule.value().trim().matches("-?\\d{1,9}")) {
            return "at_least needs a whole number, e.g. 500 for status codes from 500 up.";
        }
        if (rule.operator() == CustomRule.Operator.REGEX) {
            try {
                Pattern.compile(rule.value());
            } catch (PatternSyntaxException e) {
                return "The regular expression is not valid: " + e.getDescription() + ".";
            }
        }
        return null;
    }

    static Predicate<CharSequence> matcher(CustomRule.Operator operator, String value) {
        String lower = value.toLowerCase(Locale.ROOT);
        return switch (operator) {
            case CONTAINS -> s -> s.toString().toLowerCase(Locale.ROOT).contains(lower);
            case EQUALS -> s -> s.toString().equalsIgnoreCase(value);
            case STARTS_WITH -> s -> s.toString().toLowerCase(Locale.ROOT).startsWith(lower);
            case REGEX -> {
                Pattern p = Pattern.compile(value, Pattern.CASE_INSENSITIVE);
                yield s -> p.matcher(s).find();
            }
            case AT_LEAST -> {
                long min = Long.parseLong(value.trim());
                yield s -> {
                    try {
                        return Long.parseLong(s.toString().trim()) >= min;
                    } catch (NumberFormatException e) {
                        return false;
                    }
                };
            }
        };
    }

    /** Most events inside any window of the given length; the whole group when there is no window or no time. */
    static int peakCount(List<LogEvent> events, int windowMinutes) {
        if (windowMinutes <= 0) {
            return events.size();
        }
        List<Instant> times = events.stream().map(LogEvent::timestamp).filter(t -> t != null).sorted().toList();
        if (times.isEmpty()) {
            return events.size();
        }
        long window = windowMinutes * 60L;
        int best = 0;
        int start = 0;
        for (int end = 0; end < times.size(); end++) {
            while (times.get(end).getEpochSecond() - times.get(start).getEpochSecond() >= window) {
                start++;
            }
            best = Math.max(best, end - start + 1);
        }
        return best;
    }

    private static String description(CustomRule rule, List<String> firing, int counted) {
        String base = rule.description() == null || rule.description().isBlank()
                ? "Custom rule: " + rule.field().name().toLowerCase(Locale.ROOT) + " "
                + rule.operator().name().toLowerCase(Locale.ROOT).replace('_', ' ') + " \""
                + FindingDetector.clip(rule.value()) + "\""
                : rule.description();
        String scope = switch (rule.groupBy()) {
            case NONE -> "";
            case IP -> " from " + firing.size() + (firing.size() == 1 ? " address" : " addresses")
                    + " (" + FindingDetector.clip(String.join(", ", firing.subList(0, Math.min(5, firing.size())))) + ")";
            case USER -> " by " + firing.size() + (firing.size() == 1 ? " account" : " accounts")
                    + " (" + FindingDetector.clip(String.join(", ", firing.subList(0, Math.min(5, firing.size())))) + ")";
        };
        String window = rule.windowMinutes() > 0 ? " within " + rule.windowMinutes() + " min" : "";
        return base + ". " + counted + " matching events" + scope + "; threshold " + rule.threshold() + window + ".";
    }

    private static String clip(String value) {
        return value.length() > MAX_FIELD ? value.substring(0, MAX_FIELD) : value;
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank() ? null : s.trim();
    }

    /** Thrown from charAt when a rule has used up its time, which stops a runaway regex. */
    static final class TimeBudgetExceeded extends RuntimeException {
        TimeBudgetExceeded() {
            super("Rule took too long", null, false, false);
        }
    }

    /**
     * A CharSequence that checks the clock every 1,024 reads while the regex engine works on it.
     * Counting reads (not positions) also catches backtracking that keeps re-reading a short line.
     */
    private static final class Budgeted implements CharSequence {
        private final String text;
        private final long deadline;
        private int reads;

        Budgeted(String text, long deadline) {
            this.text = text;
            this.deadline = deadline;
        }

        @Override
        public int length() {
            return text.length();
        }

        @Override
        public char charAt(int index) {
            if ((++reads & 1023) == 0 && System.nanoTime() > deadline) {
                throw new TimeBudgetExceeded();
            }
            return text.charAt(index);
        }

        @Override
        public CharSequence subSequence(int start, int end) {
            return new Budgeted(text.substring(start, end), deadline);
        }

        @Override
        public String toString() {
            return text;
        }
    }
}
