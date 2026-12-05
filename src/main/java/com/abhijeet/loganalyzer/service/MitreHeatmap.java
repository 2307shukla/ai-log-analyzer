package com.abhijeet.loganalyzer.service;

import com.abhijeet.loganalyzer.model.CustomRule;
import com.abhijeet.loganalyzer.model.Finding;
import com.abhijeet.loganalyzer.model.Severity;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The MITRE ATT&amp;CK matrix for one log: every technique the analyzer can detect, placed under its
 * tactics, coloured by what this log actually triggered. Techniques that can be detected but were not
 * seen show the detection coverage.
 */
public final class MitreHeatmap {

    /** Enterprise ATT&amp;CK tactics in kill-chain order. */
    public static final List<String> TACTICS = List.of(
            "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
            "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
            "Collection", "Command and Control", "Exfiltration", "Impact");

    /** Tactics per technique id (without sub-technique). Covers the built-in rules and common custom ones. */
    private static final Map<String, List<String>> TACTICS_BY_TECHNIQUE = new LinkedHashMap<>();

    static {
        t("T1595", "Reconnaissance");
        t("T1592", "Reconnaissance");
        t("T1589", "Reconnaissance");
        t("T1583", "Resource Development");
        t("T1588", "Resource Development");
        t("T1190", "Initial Access");
        t("T1133", "Initial Access", "Persistence");
        t("T1566", "Initial Access");
        t("T1078", "Initial Access", "Persistence", "Privilege Escalation", "Defense Evasion");
        t("T1059", "Execution");
        t("T1047", "Execution");
        t("T1204", "Execution");
        t("T1569", "Execution");
        t("T1053", "Execution", "Persistence", "Privilege Escalation");
        t("T1136", "Persistence");
        t("T1098", "Persistence", "Privilege Escalation");
        t("T1543", "Persistence", "Privilege Escalation");
        t("T1547", "Persistence", "Privilege Escalation");
        t("T1548", "Privilege Escalation", "Defense Evasion");
        t("T1068", "Privilege Escalation");
        t("T1070", "Defense Evasion");
        t("T1562", "Defense Evasion");
        t("T1027", "Defense Evasion");
        t("T1036", "Defense Evasion");
        t("T1110", "Credential Access");
        t("T1003", "Credential Access");
        t("T1046", "Discovery");
        t("T1087", "Discovery");
        t("T1082", "Discovery");
        t("T1083", "Discovery");
        t("T1018", "Discovery");
        t("T1021", "Lateral Movement");
        t("T1005", "Collection");
        t("T1114", "Collection");
        t("T1560", "Collection");
        t("T1071", "Command and Control");
        t("T1090", "Command and Control");
        t("T1105", "Command and Control");
        t("T1572", "Command and Control");
        t("T1041", "Exfiltration");
        t("T1048", "Exfiltration");
        t("T1567", "Exfiltration");
        t("T1485", "Impact");
        t("T1486", "Impact");
        t("T1489", "Impact");
        t("T1498", "Impact");
        t("T1499", "Impact");
    }

    private static final Pattern ID = Pattern.compile("^(T\\d{4})(\\.\\d{3})?");

    private MitreHeatmap() {
    }

    public record Cell(String technique, String name, boolean detectable, int hits, String severity, List<String> rules) {
    }

    public record Column(String tactic, List<Cell> techniques, int hits) {
    }

    public record Heatmap(List<Column> tactics, int detectable, int observed, int observedTactics) {
    }

    private static void t(String id, String... tactics) {
        TACTICS_BY_TECHNIQUE.put(id, List.of(tactics));
    }

    /** Tactics for a technique such as "T1110.001 Brute Force: Password Guessing"; "Other" when unknown. */
    public static List<String> tacticsOf(String technique) {
        if (technique == null) {
            return List.of();
        }
        Matcher m = ID.matcher(technique.trim());
        if (!m.find()) {
            return List.of("Other");
        }
        return TACTICS_BY_TECHNIQUE.getOrDefault(m.group(1), List.of("Other"));
    }

    public static Heatmap build(List<Finding> findings, List<CustomRule> customRules) {
        // Every technique something can detect: built-in rules plus the workspace's rules.
        Set<String> detectable = new LinkedHashSet<>(MitreMapping.all().values());
        for (CustomRule r : customRules) {
            if (r.enabled() && r.mitre() != null && !r.mitre().isBlank()) {
                detectable.add(r.mitre().trim());
            }
        }

        Map<String, int[]> hits = new LinkedHashMap<>();
        Map<String, Severity> worst = new LinkedHashMap<>();
        Map<String, List<String>> rules = new LinkedHashMap<>();
        for (Finding f : findings) {
            if (f.mitre() == null || f.mitre().isBlank()) {
                continue;
            }
            String key = f.mitre().trim();
            detectable.add(key);
            hits.computeIfAbsent(key, k -> new int[1])[0] += Math.max(1, f.count());
            worst.merge(key, f.severity(), (a, b) -> a.ordinal() <= b.ordinal() ? a : b);
            rules.computeIfAbsent(key, k -> new ArrayList<>()).add(f.rule());
        }

        Map<String, List<Cell>> byTactic = new LinkedHashMap<>();
        for (String tactic : TACTICS) {
            byTactic.put(tactic, new ArrayList<>());
        }
        for (String technique : detectable) {
            int n = hits.containsKey(technique) ? hits.get(technique)[0] : 0;
            Cell cell = new Cell(id(technique), name(technique), true, n,
                    worst.containsKey(technique) ? worst.get(technique).name() : null,
                    rules.getOrDefault(technique, List.of()));
            for (String tactic : tacticsOf(technique)) {
                byTactic.computeIfAbsent(tactic, k -> new ArrayList<>()).add(cell);
            }
        }

        List<Column> columns = new ArrayList<>();
        int observedTactics = 0;
        for (Map.Entry<String, List<Cell>> e : byTactic.entrySet()) {
            List<Cell> cells = e.getValue();
            cells.sort((a, b) -> b.hits() != a.hits() ? Integer.compare(b.hits(), a.hits()) : a.technique().compareTo(b.technique()));
            int total = cells.stream().mapToInt(Cell::hits).sum();
            if (total > 0) {
                observedTactics++;
            }
            if (!cells.isEmpty() || TACTICS.contains(e.getKey())) {
                columns.add(new Column(e.getKey(), cells, total));
            }
        }
        return new Heatmap(columns, detectable.size(), hits.size(), observedTactics);
    }

    private static String id(String technique) {
        Matcher m = ID.matcher(technique.trim());
        return m.find() ? m.group() : technique;
    }

    private static String name(String technique) {
        String rest = technique.trim().replaceFirst("^T\\d{4}(\\.\\d{3})?\\s*", "");
        return rest.isEmpty() ? technique : rest;
    }
}
