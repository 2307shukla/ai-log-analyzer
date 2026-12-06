package com.abhijeet.loganalyzer.controller;

import com.abhijeet.loganalyzer.service.DetectionBenchmark;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;

import java.util.concurrent.atomic.AtomicReference;

/**
 * Detection quality metrics for the built-in detectors, measured against a labelled synthetic corpus.
 * The result is about the engine (not any workspace's data), so it is public and cached after the first
 * run.
 */
@Tag(name = "Detection quality", description = "Measured precision, recall and coverage on a labelled corpus")
@org.springframework.web.bind.annotation.RestController
class BenchmarkController {

    private final DetectionBenchmark benchmark;
    private final AtomicReference<DetectionBenchmark.Result> cached = new AtomicReference<>();

    BenchmarkController(DetectionBenchmark benchmark) {
        this.benchmark = benchmark;
    }

    @Operation(summary = "Precision, recall, F1 and ATT&CK coverage of the detectors on the labelled corpus")
    @org.springframework.web.bind.annotation.GetMapping("/api/benchmark")
    public DetectionBenchmark.Result benchmark() {
        DetectionBenchmark.Result result = cached.get();
        if (result == null) {
            result = benchmark.run();
            cached.set(result);
        }
        return result;
    }
}
