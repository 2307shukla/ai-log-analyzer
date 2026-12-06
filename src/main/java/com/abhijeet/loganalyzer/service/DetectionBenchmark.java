package com.abhijeet.loganalyzer.service;

import com.abhijeet.loganalyzer.model.Finding;
import com.abhijeet.loganalyzer.model.LogEvent;
import com.abhijeet.loganalyzer.model.LogSummary;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * Measures how well the built-in detectors do against a small labelled synthetic corpus, so detection
 * quality is a measured number, not a claim. Over the labelled logs it computes, by the definitions
 * below, true/false positives, missed detections, precision, recall and MITRE technique coverage.
 *
 * <ul>
 *   <li><b>True positive</b>: an expected rule fired on a malicious log.</li>
 *   <li><b>Missed (false negative)</b>: an expected rule did not fire on a malicious log.</li>
 *   <li><b>False positive</b>: any finding raised on a log labelled clean.</li>
 *   <li><b>Coverage</b>: distinct ATT&amp;CK techniques exercised, over all techniques the engine maps.</li>
 * </ul>
 */
@Service
public class DetectionBenchmark {

    private static final Logger log = LoggerFactory.getLogger(DetectionBenchmark.class);

    public record FileResult(String file, boolean malicious, int expected, int detected, int missed,
                             List<String> missedRules, List<String> unexpected) {
    }

    public record Result(int truePositives, int falsePositives, int falseNegatives, double precision, double recall,
                         double f1, int techniquesCovered, int techniquesTotal, double coverage,
                         int maliciousFiles, int cleanFiles, List<FileResult> files) {
    }

    private final LogParser parser;
    private final LogAnalysisService analysis;
    private final ObjectMapper json = new ObjectMapper();

    public DetectionBenchmark(LogParser parser, LogAnalysisService analysis) {
        this.parser = parser;
        this.analysis = analysis;
    }

    public Result run() {
        JsonNode labels;
        try (InputStream in = new ClassPathResource("benchmark/labels.json").getInputStream()) {
            labels = json.readTree(in.readAllBytes());
        } catch (Exception e) {
            log.warn("Benchmark labels not loaded: {}", e.getMessage());
            return new Result(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, List.of());
        }

        int tp = 0;
        int fp = 0;
        int fn = 0;
        int malicious = 0;
        int clean = 0;
        List<FileResult> files = new ArrayList<>();
        Set<String> coveredTechniques = new TreeSet<>();

        for (JsonNode entry : labels.path("malicious")) {
            String file = entry.path("file").asText();
            Set<String> expected = new LinkedHashSet<>();
            entry.path("expected").forEach(r -> expected.add(r.asText()));
            Set<String> fired = fired(file);
            if (fired == null) {
                continue;
            }
            malicious++;
            List<String> missed = new ArrayList<>();
            for (String rule : expected) {
                if (fired.contains(rule)) {
                    tp++;
                } else {
                    fn++;
                    missed.add(rule);
                }
            }
            // Extra detections beyond the labels are noted, not scored (labels are partial, not exhaustive).
            List<String> unexpected = new ArrayList<>();
            for (String rule : fired) {
                if (!expected.contains(rule)) {
                    unexpected.add(rule);
                }
                String technique = MitreMapping.technique(rule);
                if (technique != null && !technique.isBlank()) {
                    coveredTechniques.add(technique.replaceAll("\\s.*", ""));
                }
            }
            files.add(new FileResult(file, true, expected.size(), expected.size() - missed.size(),
                    missed.size(), missed, unexpected));
        }

        for (JsonNode node : labels.path("clean")) {
            String file = node.asText();
            Set<String> fired = fired(file);
            if (fired == null) {
                continue;
            }
            clean++;
            fp += fired.size();
            files.add(new FileResult(file, false, 0, 0, 0, List.of(), new ArrayList<>(fired)));
        }

        double precision = tp + fp == 0 ? 1 : (double) tp / (tp + fp);
        double recall = tp + fn == 0 ? 1 : (double) tp / (tp + fn);
        double f1 = precision + recall == 0 ? 0 : 2 * precision * recall / (precision + recall);
        int techniquesTotal = new LinkedHashSet<>(MitreMapping.all().values()).stream()
                .map(t -> t.replaceAll("\\s.*", "")).collect(java.util.stream.Collectors.toSet()).size();
        double coverage = techniquesTotal == 0 ? 0 : (double) coveredTechniques.size() / techniquesTotal;

        return new Result(tp, fp, fn, round(precision), round(recall), round(f1), coveredTechniques.size(),
                techniquesTotal, round(coverage), malicious, clean, files);
    }

    /** The rule ids that fired on one corpus file, or null when the file could not be read. */
    private Set<String> fired(String resource) {
        try (InputStream in = new ClassPathResource(resource).getInputStream()) {
            List<LogEvent> events = parser.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8));
            LogSummary summary = analysis.summarize(events);
            Set<String> rules = new LinkedHashSet<>();
            summary.findings().forEach(f -> rules.add(f.rule()));
            return rules;
        } catch (Exception e) {
            log.warn("Benchmark file {} could not be analysed: {}", resource, e.getMessage());
            return null;
        }
    }

    private static double round(double v) {
        return Math.round(v * 1000.0) / 1000.0;
    }
}
