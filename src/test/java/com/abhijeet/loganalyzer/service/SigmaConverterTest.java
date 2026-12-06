package com.abhijeet.loganalyzer.service;

import com.abhijeet.loganalyzer.model.CustomRule;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** The Sigma → rule converter: supported shapes convert, unsupported ones are reported, not mis-converted. */
class SigmaConverterTest {

    private SigmaConverter.Converted only(String yaml) {
        List<SigmaConverter.Converted> out = SigmaConverter.convert(yaml);
        assertThat(out).hasSize(1);
        return out.get(0);
    }

    @Test
    void convertsAContainsSelectionWithMitreAndLevel() {
        SigmaConverter.Converted c = only("""
                title: Log4Shell JNDI
                level: critical
                tags:
                  - attack.t1190
                detection:
                  selection:
                    c-uri|contains: '${jndi:'
                  condition: selection
                """);
        assertThat(c.supported()).isTrue();
        CustomRule r = c.rule();
        assertThat(r.name()).isEqualTo("Log4Shell JNDI");
        assertThat(r.field()).isEqualTo(CustomRule.Field.PATH);
        assertThat(r.operator()).isEqualTo(CustomRule.Operator.CONTAINS);
        assertThat(r.value()).isEqualTo("${jndi:");
        assertThat(r.severity().name()).isEqualTo("CRITICAL");
        assertThat(r.mitre()).isEqualTo("T1190");
    }

    @Test
    void aListOfValuesBecomesAnAnchoredRegexAlternation() {
        SigmaConverter.Converted c = only("""
                title: Suspicious agents
                detection:
                  selection:
                    c-useragent:
                      - sqlmap
                      - nikto
                  condition: selection
                """);
        assertThat(c.supported()).isTrue();
        assertThat(c.rule().field()).isEqualTo(CustomRule.Field.USER_AGENT);
        assertThat(c.rule().operator()).isEqualTo(CustomRule.Operator.REGEX);
        assertThat(c.rule().value()).contains("sqlmap").contains("nikto").contains("|");
    }

    @Test
    void unknownFieldFallsBackToTheWholeLine() {
        SigmaConverter.Converted c = only("""
                title: Odd field
                detection:
                  selection:
                    WeirdCustomField|contains: badstuff
                  condition: selection
                """);
        assertThat(c.supported()).isTrue();
        assertThat(c.rule().field()).isEqualTo(CustomRule.Field.RAW);
        assertThat(c.reason()).contains("whole line");
    }

    @Test
    void combinedConditionsAndAggregationsAreReportedUnsupported() {
        assertThat(only("""
                title: Two selections
                detection:
                  a: {c-uri|contains: x}
                  b: {c-uri|contains: y}
                  condition: a and b
                """).supported()).isFalse();

        assertThat(only("""
                title: Aggregation
                detection:
                  selection: {user: admin}
                  condition: selection | count() by src_ip > 5
                """).supported()).isFalse();
    }

    @Test
    void invalidYamlAndEmptyInputAreHandled() {
        assertThat(SigmaConverter.convert("")).isEmpty();
        List<SigmaConverter.Converted> bad = SigmaConverter.convert(":\n  - [unterminated");
        assertThat(bad).hasSize(1);
        assertThat(bad.get(0).supported()).isFalse();
    }

    @Test
    void severalDocumentsConvertIndependently() {
        List<SigmaConverter.Converted> out = SigmaConverter.convert("""
                title: One
                detection: {selection: {c-uri|contains: a}, condition: selection}
                ---
                title: Two
                detection: {selection: {user: admin}, condition: selection}
                """);
        assertThat(out).hasSize(2);
        assertThat(out).allMatch(SigmaConverter.Converted::supported);
    }
}
