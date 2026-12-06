package com.abhijeet.loganalyzer.service;

import com.abhijeet.loganalyzer.model.Finding;
import com.abhijeet.loganalyzer.model.LogFormat;
import com.abhijeet.loganalyzer.model.LogSummary;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

/** Azure Activity Log and GCP audit logs parse to the shared cloud categories so the cloud rules fire. */
class CloudFormatsTest {

    private final LogParser parser = new LogParser();
    private final LogAnalysisService service = new LogAnalysisService(null);

    private LogSummary summarize(String resource) throws Exception {
        try (InputStream in = getClass().getResourceAsStream("/" + resource)) {
            return service.summarize(parser.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8)));
        }
    }

    private Set<String> rules(LogSummary s) {
        return s.findings().stream().map(Finding::rule).collect(Collectors.toSet());
    }

    @Test
    void azureActivityLogFiresCloudDetections() throws Exception {
        LogSummary s = summarize("samples/azure-activity.json");
        assertThat(s.detectedFormat()).contains("Azure");
        assertThat(rules(s)).contains("IAM_CHANGES", "DELETED_RESOURCES", "CLOUD_LOGGING_DISABLED",
                "CONSOLE_LOGIN_WITHOUT_MFA");
    }

    @Test
    void gcpAuditLogFiresCloudDetections() throws Exception {
        LogSummary s = summarize("samples/gcp-audit.json");
        assertThat(s.detectedFormat()).contains("GCP");
        assertThat(rules(s)).contains("IAM_CHANGES", "DELETED_RESOURCES", "CLOUD_LOGGING_DISABLED");
    }

    @Test
    void azureAndGcpParseAsTheirOwnFormats() throws Exception {
        LogSummary azure = summarize("samples/azure-activity.json");
        LogSummary gcp = summarize("samples/gcp-audit.json");
        assertThat(azure.formats().keySet()).contains(LogFormat.AZURE.label());
        assertThat(gcp.formats().keySet()).contains(LogFormat.GCP.label());
    }
}
