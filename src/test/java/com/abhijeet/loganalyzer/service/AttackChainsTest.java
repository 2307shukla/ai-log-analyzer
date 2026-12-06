package com.abhijeet.loganalyzer.service;

import com.abhijeet.loganalyzer.model.LogEvent;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** Multi-stage correlation: a scan → brute force → success chain, and correlation across two log sources. */
class AttackChainsTest {

    private final LogParser parser = new LogParser();

    @Test
    void reconstructsAKillChainForOneActor() {
        StringBuilder log = new StringBuilder();
        // Recon: vulnerability scanner hitting the web app.
        for (int i = 0; i < 3; i++) {
            log.append("203.0.113.9 - - [12/Nov/2026:08:0").append(i).append(":00 +0000] ")
                    .append("\"GET /admin HTTP/1.1\" 404 1 \"-\" \"Nmap Scripting Engine\"\n");
        }
        // Credential access then a successful login after failures (same IP) in SSH.
        for (int i = 0; i < 5; i++) {
            log.append("Nov 12 08:1").append(i).append(":00 host sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2\n");
        }
        log.append("Nov 12 08:16:00 host sshd[1]: Accepted password for root from 203.0.113.9 port 22 ssh2\n");

        List<LogEvent> events = parser.parse(log.toString());
        AttackChains.Result r = AttackChains.build(events);

        assertThat(r.chains()).isNotEmpty();
        AttackChains.Chain chain = r.chains().get(0);
        assertThat(chain.actor()).isEqualTo("203.0.113.9");
        assertThat(chain.tacticsReached()).isGreaterThanOrEqualTo(2);
        assertThat(chain.compromised()).isTrue();
        assertThat(chain.crossSource()).as("web + SSH are two sources").isTrue();
        assertThat(chain.sources()).hasSizeGreaterThanOrEqualTo(2);
        assertThat(chain.score()).isGreaterThan(40);
        assertThat(r.multiStage()).isGreaterThanOrEqualTo(1);
        assertThat(r.crossSource()).isGreaterThanOrEqualTo(1);
    }

    @Test
    void ordinaryTrafficProducesNoChains() {
        String line = "198.51.100.1 - - [12/Nov/2026:08:09:03 +0000] \"GET / HTTP/1.1\" 200 512 \"-\" \"Mozilla/5.0\"\n";
        assertThat(AttackChains.build(parser.parse(line.repeat(20))).chains()).isEmpty();
    }
}
