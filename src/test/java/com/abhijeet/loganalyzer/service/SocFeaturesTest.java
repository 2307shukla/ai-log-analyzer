package com.abhijeet.loganalyzer.service;

import com.abhijeet.loganalyzer.model.CustomRule;
import com.abhijeet.loganalyzer.model.Finding;
import com.abhijeet.loganalyzer.model.LogEvent;
import com.abhijeet.loganalyzer.model.Severity;
import com.abhijeet.loganalyzer.security.ApiException;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Heatmap, attack timeline, threat-intel sets, custom rules and the root-cause answer checks. */
class SocFeaturesTest {

    private final LogParser parser = new LogParser();

    private static Finding finding(String rule, Severity s, String mitre, int count) {
        return new Finding(rule, rule, s, mitre, count, "d", List.of(), "r");
    }

    private static CustomRule rule(CustomRule.Field field, CustomRule.Operator op, String value, int threshold,
                                   CustomRule.GroupBy groupBy, int window) {
        return new CustomRule(7, "rule", null, Severity.HIGH, field, op, value, threshold, groupBy, window,
                null, null, true, 1);
    }

    // ---------------------------------------------------------------- heatmap

    @Test
    void heatmapPlacesTechniquesUnderTheirTacticsAndCountsHits() {
        MitreHeatmap.Heatmap h = MitreHeatmap.build(List.of(
                finding("BRUTE", Severity.HIGH, "T1110.001 Brute Force: Password Guessing", 40),
                finding("BRUTE2", Severity.CRITICAL, "T1110.001 Brute Force: Password Guessing", 2)), List.of());
        MitreHeatmap.Column cred = h.tactics().stream().filter(c -> c.tactic().equals("Credential Access")).findFirst().orElseThrow();
        MitreHeatmap.Cell cell = cred.techniques().get(0);
        assertThat(cell.technique()).isEqualTo("T1110.001");
        assertThat(cell.hits()).isEqualTo(42);
        assertThat(cell.severity()).isEqualTo("CRITICAL");
        assertThat(h.observed()).isEqualTo(1);
        assertThat(h.observedTactics()).isEqualTo(1);
        assertThat(h.detectable()).isGreaterThan(1);
        assertThat(MitreHeatmap.tacticsOf("T1078 Valid Accounts")).contains("Initial Access", "Persistence");
        assertThat(MitreHeatmap.tacticsOf("nonsense")).containsExactly("Other");
    }

    // --------------------------------------------------------- attack timeline

    @Test
    void timelineShowsGuessingThenSuccessAsACompromise() {
        StringBuilder log = new StringBuilder();
        for (int i = 0; i < 5; i++) {
            log.append("Nov 12 08:00:0").append(i).append(" host sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2\n");
        }
        log.append("Nov 12 08:00:09 host sshd[1]: Accepted password for root from 203.0.113.9 port 22 ssh2\n");
        AttackTimeline.Result r = AttackTimeline.build(parser.parse(log.toString()));
        assertThat(r.actors()).hasSize(1);
        AttackTimeline.Actor actor = r.actors().get(0);
        assertThat(actor.actor()).isEqualTo("203.0.113.9");
        assertThat(actor.compromised()).isTrue();
        assertThat(actor.worst()).isEqualTo(Severity.CRITICAL);
        assertThat(actor.steps()).hasSize(2);
        assertThat(actor.steps().get(0).count()).isEqualTo(5);
        assertThat(actor.steps().get(1).label()).contains("after 5 failed");
    }

    @Test
    void timelineIgnoresOrdinaryTraffic() {
        String line = "198.51.100.1 - - [12/Nov/2026:08:09:03 +0000] \"GET / HTTP/1.1\" 200 512 \"-\" \"Mozilla/5.0\"\n";
        assertThat(AttackTimeline.build(parser.parse(line.repeat(20))).actors()).isEmpty();
    }

    // ------------------------------------------------------------------ IpSet

    @Test
    void ipSetMatchesAddressesAndRanges() {
        IpSet set = IpSet.parse("# comment\n203.0.113.5\n198.51.100.0/24 ; note\n10.0.0.0/4\nnot an ip\n");
        assertThat(set.contains("203.0.113.5")).isTrue();
        assertThat(set.contains("198.51.100.200")).isTrue();
        assertThat(set.contains("198.51.101.1")).isFalse();
        assertThat(set.contains("10.1.1.1")).as("/4 is refused as too broad").isFalse();
        assertThat(set.contains("::1")).isFalse();
    }

    // ------------------------------------------------------------ custom rules

    @Test
    void customRuleCountsPerAddressInsideTheWindow() {
        StringBuilder log = new StringBuilder();
        for (int i = 0; i < 4; i++) {
            log.append("203.0.113.7 - - [12/Nov/2026:08:0").append(i).append(":00 +0000] \"GET /wp-login.php HTTP/1.1\" 404 1 \"-\" \"x\"\n");
        }
        log.append("198.51.100.3 - - [12/Nov/2026:08:00:00 +0000] \"GET /wp-login.php HTTP/1.1\" 404 1 \"-\" \"x\"\n");
        List<LogEvent> events = parser.parse(log.toString());
        CustomRule perIp = rule(CustomRule.Field.PATH, CustomRule.Operator.CONTAINS, "wp-login", 4, CustomRule.GroupBy.IP, 10);
        CustomRuleEngine.Result r = CustomRuleEngine.run(events, perIp);
        assertThat(r.matched()).isEqualTo(5);
        assertThat(r.peak()).isEqualTo(4);
        assertThat(r.finding()).isNotNull();
        assertThat(r.finding().rule()).isEqualTo("CUSTOM_7");

        CustomRule tightWindow = rule(CustomRule.Field.PATH, CustomRule.Operator.CONTAINS, "wp-login", 4, CustomRule.GroupBy.IP, 2);
        assertThat(CustomRuleEngine.run(events, tightWindow).finding()).isNull();

        CustomRule status = rule(CustomRule.Field.STATUS, CustomRule.Operator.AT_LEAST, "400", 5, CustomRule.GroupBy.NONE, 0);
        assertThat(CustomRuleEngine.run(events, status).finding()).isNotNull();
    }

    @Test
    void slowRegexIsStoppedInsteadOfHangingTheServer() {
        String evil = "a".repeat(5000) + "!";
        List<LogEvent> events = parser.parse((evil + "\n").repeat(50));
        CustomRule r = rule(CustomRule.Field.RAW, CustomRule.Operator.REGEX, "(a|aa)+$", 1, CustomRule.GroupBy.NONE, 0);
        long start = System.nanoTime();
        CustomRuleEngine.Result result = CustomRuleEngine.run(events, r);
        assertThat(result.timedOut()).isTrue();
        assertThat((System.nanoTime() - start) / 1_000_000).isLessThan(3_000);
    }

    @Test
    void invalidRulesAreExplained() {
        assertThat(CustomRuleEngine.problem(rule(CustomRule.Field.RAW, CustomRule.Operator.REGEX, "([", 1, CustomRule.GroupBy.NONE, 0)))
                .contains("not valid");
        assertThat(CustomRuleEngine.problem(rule(CustomRule.Field.STATUS, CustomRule.Operator.AT_LEAST, "abc", 1, CustomRule.GroupBy.NONE, 0)))
                .contains("whole number");
        assertThat(CustomRuleEngine.problem(rule(CustomRule.Field.RAW, CustomRule.Operator.CONTAINS, "x", 0, CustomRule.GroupBy.NONE, 0)))
                .contains("threshold");
    }

    // -------------------------------------------------------------- root cause

    @Test
    void rootCauseAnswerIsCheckedAndOrdered() {
        RootCauseService service = new RootCauseService(new LogAnalysisService(null));
        RootCauseService.RootCause rc = service.parse("Here you go:\n```json\n{\"rootCause\": \"SSH allows passwords\", "
                + "\"confidence\": \"HIGH\", \"category\": \"credential attack\", \"evidence\": [\"40 failures\", 3], "
                + "\"remediation\": [{\"priority\": 2, \"action\": \"Rotate the root password\"}, {\"priority\": 1, \"action\": \"Block 203.0.113.9\", \"command\": \"ufw deny from 203.0.113.9\"}, {\"action\": \"\"}]}\n```");
        assertThat(rc.rootCause()).isEqualTo("SSH allows passwords");
        assertThat(rc.confidence()).isEqualTo("high");
        assertThat(rc.remediation()).extracting(RootCauseService.Fix::action)
                .containsExactly("Block 203.0.113.9", "Rotate the root password");
        assertThat(rc.evidence()).containsExactly("40 failures", "3");

        assertThat(service.parse("{\"rootCause\":\"x\",\"confidence\":\"certain\"}").confidence()).isEqualTo("low");
        assertThatThrownBy(() -> service.parse("no json here")).isInstanceOf(ApiException.class);
        assertThatThrownBy(() -> service.parse("{\"confidence\":\"high\"}")).isInstanceOf(ApiException.class);
    }

    @Test
    void rootCauseOfACleanLogNeedsNoAiCall() {
        String line = "198.51.100.1 - - [12/Nov/2026:08:09:03 +0000] \"GET / HTTP/1.1\" 200 512 \"-\" \"Mozilla/5.0\"\n";
        RootCauseService service = new RootCauseService(new LogAnalysisService(null));
        assertThat(service.explain(parser.parse(line), com.abhijeet.loganalyzer.model.AnalysisContext.NONE).category())
                .isEqualTo("none");
    }
}
