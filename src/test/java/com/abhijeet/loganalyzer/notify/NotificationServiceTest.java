package com.abhijeet.loganalyzer.notify;

import com.abhijeet.loganalyzer.model.Finding;
import com.abhijeet.loganalyzer.model.Severity;
import com.abhijeet.loganalyzer.team.ChannelRepository.Kind;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.StaticListableBeanFactory;
import org.springframework.mail.javamail.JavaMailSender;

import java.net.InetAddress;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class NotificationServiceTest {

    private final NotificationService service = new NotificationService(null,
            new StaticListableBeanFactory().getBeanProvider(JavaMailSender.class), "", "", "https://app.example.com/",
            new SimpleMeterRegistry());

    private static NotificationService.AlertEvent event() {
        return new NotificationService.AlertEvent(1, "Team <b>", "upload", "auth.log", "HIGH", 70, List.of(
                new Finding("BRUTE", "Brute force <script>", Severity.HIGH, "T1110 Brute Force", 40, "desc", List.of(), "fix"),
                new Finding("NOISE", "Low thing", Severity.LOW, null, 1, "desc", List.of(), "fix")));
    }

    @Test
    void targetsAreChecked() {
        assertThat(service.problem(Kind.SLACK, "https://hooks.slack.com/services/T/B/X")).isNull();
        assertThat(service.problem(Kind.SLACK, "https://hooks.slack.com.evil.com/x")).isNotNull();
        assertThat(service.problem(Kind.TEAMS, "https://prod-1.westus.logic.azure.com/workflows/abc")).isNull();
        assertThat(service.problem(Kind.TEAMS, "https://example.com/x")).isNotNull();
        assertThat(service.problem(Kind.WEBHOOK, "https://hooks.example.com/x")).isNull();
        assertThat(service.problem(Kind.WEBHOOK, "http://hooks.example.com/x")).isNotNull();
        assertThat(service.problem(Kind.WEBHOOK, "https://user:pw@hooks.example.com/x")).isNotNull();
        assertThat(service.problem(Kind.WEBHOOK, "https://localhost/x")).isNotNull();
        assertThat(service.problem(Kind.WEBHOOK, "https://192.168.1.10/x")).isNotNull();
        assertThat(service.problem(Kind.EMAIL, "soc@example.com")).contains("not set up");
        assertThat(service.problem(Kind.EMAIL, "not an email")).isNotNull();
    }

    @Test
    void onlyFindingsAtOrAboveTheMinimumAreSent() {
        assertThat(NotificationService.relevant(event().findings(), Severity.HIGH)).extracting(Finding::rule).containsExactly("BRUTE");
        assertThat(NotificationService.relevant(event().findings(), Severity.LOW)).hasSize(2);
    }

    @Test
    void payloadsEscapeAndLink() throws Exception {
        String slack = service.slack(event());
        assertThat(slack).contains("&lt;script&gt;").doesNotContain("<script>").contains("https://app.example.com/workspace.html");
        assertThat(service.teams(event())).contains("AdaptiveCard").contains("Open the workspace");
        assertThat(service.webhook(event())).contains("\"riskScore\":70").contains("\"event\":\"findings\"");
        assertThat(service.plainText(event())).contains("[HIGH] Brute force").contains("Fix: fix");
    }

    @Test
    void signatureIsHmacSha256() {
        // RFC 4231 test case 2.
        assertThat(NotificationService.sign("Jefe", "what do ya want for nothing?"))
                .isEqualTo("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        assertThat(NotificationService.newSecret()).startsWith("whsec_").hasSize(6 + 48);
    }

    @Test
    void privateAddressesAreNeverPosted() throws Exception {
        assertThat(WebhookTransport.Http.isPublic(InetAddress.getByName("127.0.0.1"))).isFalse();
        assertThat(WebhookTransport.Http.isPublic(InetAddress.getByName("10.1.2.3"))).isFalse();
        assertThat(WebhookTransport.Http.isPublic(InetAddress.getByName("169.254.169.254"))).isFalse();
        assertThat(WebhookTransport.Http.isPublic(InetAddress.getByName("100.64.0.1"))).isFalse();
        assertThat(WebhookTransport.Http.isPublic(InetAddress.getByName("fd00::1"))).isFalse();
        assertThat(WebhookTransport.Http.isPublic(InetAddress.getByName("8.8.8.8"))).isTrue();
    }
}
