package com.abhijeet.loganalyzer.service;

import com.abhijeet.loganalyzer.model.CustomRule;
import com.abhijeet.loganalyzer.model.CustomRule.Field;
import com.abhijeet.loganalyzer.model.CustomRule.GroupBy;
import com.abhijeet.loganalyzer.model.CustomRule.Operator;
import com.abhijeet.loganalyzer.model.Severity;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Converts <a href="https://sigmahq.io">Sigma</a> detection rules (YAML) into this app's own rules,
 * for the ones it can express. Sigma is the common language teams share detections in; supporting a
 * practical subset lets a workspace import community rules.
 *
 * <p>Supported: a single {@code selection} block whose {@code condition} just names it, with one field
 * (optionally {@code |contains}, {@code |startswith}, {@code |endswith}, {@code |re}) and a value or a
 * list of values. Combined conditions ({@code and}/{@code or}/{@code not}/{@code 1 of}), aggregations
 * ({@code | count() by}) and multiple selections are reported as unsupported rather than mis-converted.
 */
public final class SigmaConverter {

    /** One rule from the input: either converted, or skipped with a reason. */
    public record Converted(String title, CustomRule rule, boolean supported, String reason) {
    }

    private static final int MAX_DOCS = 200;
    private static final Pattern ATTACK_TAG = Pattern.compile("attack\\.t(\\d{4}(?:\\.\\d{3})?)", Pattern.CASE_INSENSITIVE);

    /** Field names Sigma rules commonly use, mapped to the part of an event we match. Others fall back to RAW. */
    private static final Map<String, Field> FIELDS = new LinkedHashMap<>();

    static {
        for (String s : List.of("uri", "url", "request", "requesturl", "c-uri", "cs-uri-stem", "cs-uri-query",
                "uri_path", "uri_query", "path")) {
            FIELDS.put(s, Field.PATH);
        }
        for (String s : List.of("src_ip", "source_ip", "srcip", "sourceip", "client_ip", "clientip", "c-ip",
                "ipaddress", "sourceipaddress", "src", "remoteip", "remote_addr")) {
            FIELDS.put(s, Field.IP);
        }
        for (String s : List.of("user", "username", "user_name", "targetusername", "subjectusername", "account",
                "accountname", "samaccountname")) {
            FIELDS.put(s, Field.USER);
        }
        for (String s : List.of("useragent", "user_agent", "c-useragent", "cs-user-agent", "http_user_agent")) {
            FIELDS.put(s, Field.USER_AGENT);
        }
        for (String s : List.of("method", "cs-method", "http_method", "verb")) {
            FIELDS.put(s, Field.METHOD);
        }
        for (String s : List.of("status", "sc-status", "status_code", "statuscode", "response", "http_status")) {
            FIELDS.put(s, Field.STATUS);
        }
        for (String s : List.of("level", "severity", "loglevel")) {
            FIELDS.put(s, Field.LEVEL);
        }
    }

    private SigmaConverter() {
    }

    /** Parses one or more YAML documents (separated by {@code ---}); each becomes a {@link Converted}. */
    public static List<Converted> convert(String yaml) {
        List<Converted> out = new ArrayList<>();
        if (yaml == null || yaml.isBlank()) {
            return out;
        }
        if (yaml.length() > 500_000) {
            out.add(new Converted("(input)", null, false, "The Sigma input is too large (max 500 KB)."));
            return out;
        }
        // SnakeYAML parses lazily as the iterator advances, so a syntax error can surface on any next();
        // the whole walk is guarded, and each document is converted independently.
        java.util.Iterator<Object> docs;
        try {
            LoaderOptions options = new LoaderOptions();
            options.setMaxAliasesForCollections(64);
            docs = new Yaml(new SafeConstructor(options)).loadAll(yaml).iterator();
        } catch (Exception e) {
            out.add(new Converted("(input)", null, false, "That is not valid YAML."));
            return out;
        }
        int n = 0;
        while (true) {
            Object doc;
            try {
                if (!docs.hasNext()) {
                    break;
                }
                doc = docs.next();
            } catch (Exception e) {
                out.add(new Converted("(input)", null, false, "That is not valid YAML."));
                break;
            }
            if (++n > MAX_DOCS) {
                out.add(new Converted("(input)", null, false, "Too many rules in one import (max " + MAX_DOCS + ")."));
                break;
            }
            if (doc == null) {
                continue;
            }
            try {
                out.add(one(doc));
            } catch (Unsupported u) {
                out.add(new Converted(u.title, null, false, u.getMessage()));
            } catch (Exception e) {
                out.add(new Converted("(rule)", null, false, "Could not read this rule."));
            }
        }
        return out;
    }

    @SuppressWarnings("unchecked")
    private static Converted one(Object doc) {
        if (!(doc instanceof Map<?, ?> raw)) {
            throw new Unsupported("(rule)", "A Sigma rule must be a YAML mapping.");
        }
        Map<String, Object> map = (Map<String, Object>) raw;
        String title = str(map.get("title"), "Imported Sigma rule");
        Object detectionObj = map.get("detection");
        if (!(detectionObj instanceof Map)) {
            throw new Unsupported(title, "No 'detection' block.");
        }
        Map<String, Object> detection = (Map<String, Object>) detectionObj;
        Object conditionObj = detection.get("condition");
        if (conditionObj instanceof List) {
            throw new Unsupported(title, "Multiple conditions are not supported yet.");
        }
        String condition = str(conditionObj, "").trim();

        // The identifiers are the selection blocks; the condition must reference exactly one of them.
        List<String> selections = new ArrayList<>();
        for (String key : detection.keySet()) {
            if (!key.equals("condition")) {
                selections.add(key);
            }
        }
        if (selections.isEmpty()) {
            throw new Unsupported(title, "The detection has no selection block.");
        }
        if (!condition.isEmpty() && !selections.contains(condition)) {
            throw new Unsupported(title, "Only a condition that is a single selection name is supported (got \""
                    + clip(condition) + "\").");
        }
        if (condition.isEmpty() && selections.size() > 1) {
            throw new Unsupported(title, "Multiple selections without a simple condition are not supported.");
        }
        String selName = condition.isEmpty() ? selections.get(0) : condition;
        Object selObj = detection.get(selName);
        if (!(selObj instanceof Map)) {
            throw new Unsupported(title, "Keyword/list selections are not supported; use field: value.");
        }
        Map<String, Object> selection = (Map<String, Object>) selObj;
        if (selection.size() != 1) {
            throw new Unsupported(title, "Only a single-field selection is supported (this one has "
                    + selection.size() + " fields).");
        }
        Map.Entry<String, Object> entry = selection.entrySet().iterator().next();
        return build(title, map, entry.getKey(), entry.getValue());
    }

    private static Converted build(String title, Map<String, Object> map, String fieldSpec, Object valueObj) {
        String[] parts = fieldSpec.split("\\|");
        String fieldName = parts[0].trim().toLowerCase(Locale.ROOT);
        String modifier = parts.length > 1 ? parts[parts.length - 1].trim().toLowerCase(Locale.ROOT) : "";
        Field field = FIELDS.getOrDefault(fieldName, Field.RAW);

        List<String> values = new ArrayList<>();
        if (valueObj instanceof List<?> list) {
            for (Object v : list) {
                values.add(String.valueOf(v));
            }
        } else {
            values.add(String.valueOf(valueObj));
        }
        if (values.isEmpty()) {
            throw new Unsupported(title, "The selection has no value.");
        }

        Operator operator;
        String value;
        switch (modifier) {
            case "contains" -> {
                operator = values.size() == 1 ? Operator.CONTAINS : Operator.REGEX;
                value = values.size() == 1 ? values.get(0) : alternation(values);
            }
            case "startswith" -> {
                operator = values.size() == 1 ? Operator.STARTS_WITH : Operator.REGEX;
                value = values.size() == 1 ? values.get(0) : "^(" + joinQuoted(values) + ")";
            }
            case "endswith" -> {
                operator = Operator.REGEX;
                value = "(" + joinQuoted(values) + ")$";
            }
            case "re" -> {
                if (values.size() != 1) {
                    throw new Unsupported(title, "A regex selection must have a single pattern.");
                }
                operator = Operator.REGEX;
                value = values.get(0);
            }
            case "", "all" -> {
                // Plain equality, or an OR of values expressed as an anchored regex alternation.
                operator = values.size() == 1 ? Operator.EQUALS : Operator.REGEX;
                value = values.size() == 1 ? values.get(0) : "^(" + joinQuoted(values) + ")$";
            }
            default -> throw new Unsupported(title, "The modifier '|" + clip(modifier) + "' is not supported yet.");
        }
        if (value.length() > CustomRule.MAX_VALUE) {
            throw new Unsupported(title, "The converted match value is too long.");
        }

        CustomRule rule = new CustomRule(0, clip80(title), str(map.get("description"), null),
                severity(str(map.get("level"), "")), field, operator, value, 1, GroupBy.NONE, 0,
                mitre(map.get("tags")), "Imported from Sigma. Review and tune before relying on it.", true, 1);
        String problem = CustomRuleEngine.problem(rule);
        if (problem != null) {
            throw new Unsupported(title, problem);
        }
        String note = field == Field.RAW && !FIELDS.containsKey(fieldName)
                ? "Field '" + clip(fieldName) + "' has no direct mapping; matched against the whole line."
                : null;
        return new Converted(title, rule, true, note);
    }

    private static String alternation(List<String> values) {
        return joinQuoted(values);
    }

    private static String joinQuoted(List<String> values) {
        List<String> quoted = new ArrayList<>();
        for (String v : values) {
            quoted.add(Pattern.quote(v));
        }
        return String.join("|", quoted);
    }

    private static Severity severity(String level) {
        return switch (level.trim().toLowerCase(Locale.ROOT)) {
            case "critical" -> Severity.CRITICAL;
            case "high" -> Severity.HIGH;
            case "low", "informational", "info" -> Severity.LOW;
            default -> Severity.MEDIUM;
        };
    }

    @SuppressWarnings("unchecked")
    private static String mitre(Object tags) {
        if (tags instanceof List<?> list) {
            for (Object tag : list) {
                Matcher m = ATTACK_TAG.matcher(String.valueOf(tag));
                if (m.find()) {
                    return "T" + m.group(1).toUpperCase(Locale.ROOT);
                }
            }
        }
        return null;
    }

    private static String str(Object o, String fallback) {
        if (o == null) {
            return fallback;
        }
        String s = String.valueOf(o).strip();
        return s.isEmpty() ? fallback : s;
    }

    private static String clip(String s) {
        return s == null ? "" : (s.length() > 60 ? s.substring(0, 60) + "…" : s);
    }

    private static String clip80(String s) {
        return s.length() > 80 ? s.substring(0, 80) : s;
    }

    /** A rule we chose not to convert, with a user-facing reason. */
    private static final class Unsupported extends RuntimeException {
        final String title;

        Unsupported(String title, String message) {
            super(message);
            this.title = title;
        }
    }
}
