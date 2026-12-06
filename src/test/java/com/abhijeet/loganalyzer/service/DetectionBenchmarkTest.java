package com.abhijeet.loganalyzer.service;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The detection benchmark both exposes quality metrics and guards them: every labelled expected rule
 * must still fire (recall 1.0), and the clean logs must stay clean (no false positives).
 */
class DetectionBenchmarkTest {

    private final DetectionBenchmark benchmark = new DetectionBenchmark(new LogParser(), new LogAnalysisService(null));

    @Test
    void everyExpectedDetectionFiresAndCleanLogsStayClean() {
        DetectionBenchmark.Result r = benchmark.run();

        assertThat(r.maliciousFiles()).isEqualTo(9);
        assertThat(r.cleanFiles()).isEqualTo(2);
        assertThat(r.truePositives()).isGreaterThan(30);
        assertThat(r.falseNegatives()).as("every labelled rule should fire").isZero();
        assertThat(r.recall()).isEqualTo(1.0);
        assertThat(r.falsePositives()).as("clean logs must not raise findings").isZero();
        assertThat(r.precision()).isEqualTo(1.0);
        assertThat(r.coverage()).isGreaterThan(0.0);
        assertThat(r.techniquesCovered()).isGreaterThan(0);
    }
}
