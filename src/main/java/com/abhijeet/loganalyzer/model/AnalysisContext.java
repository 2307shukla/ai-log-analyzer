package com.abhijeet.loganalyzer.model;

import java.util.List;

/**
 * What a workspace adds to an analysis: its own detection rules and its indicators of compromise.
 * Visitors without a workspace get {@link #NONE}.
 */
public record AnalysisContext(List<CustomRule> rules, List<Indicator> indicators) {

    public static final AnalysisContext NONE = new AnalysisContext(List.of(), List.of());

    /** An indicator of compromise: an IP address, a domain name, or a text fragment. */
    public record Indicator(String kind, String value, String note) {
    }

    public AnalysisContext {
        rules = rules == null ? List.of() : List.copyOf(rules);
        indicators = indicators == null ? List.of() : List.copyOf(indicators);
    }
}
