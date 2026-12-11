package io.logsentry;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class LogSentryTest {

    private static final LocalDateTime START = LocalDateTime.of(2026, 3, 2, 9, 0);
    private final SshLogParser parser = new SshLogParser(2026);
    private final Detector detector = new Detector(new Detector.Config(Duration.ofSeconds(60), 3, 3));

    private List<Alert.Type> feed(int second, String user, boolean success) {
        List<Alert.Type> types = new ArrayList<>();
        for (Alert alert : detector.accept(new LoginEvent(START.plusSeconds(second), user, "192.0.2.1", success))) {
            types.add(alert.type());
        }
        return types;
    }

    @Test
    void parsesClassicSyslog() {
        LoginEvent event = parser.parse(
                "Mar  2 09:12:01 web sshd[811]: Failed password for invalid user admin from 192.0.2.7 port 4022 ssh2")
                .orElseThrow();
        assertEquals(new LoginEvent(LocalDateTime.of(2026, 3, 2, 9, 12, 1), "admin", "192.0.2.7", false), event);
    }

    @Test
    void parsesIsoTimestampsAndKeyLogins() {
        LoginEvent event = parser.parse("2026-03-02T09:12:01.123456+00:00 web sshd-session[811]: "
                + "Accepted publickey for alice from 2001:db8::1 port 4022 ssh2: ED25519 SHA256:abc").orElseThrow();
        assertTrue(event.success());
        assertEquals("2001:db8::1", event.address());
    }

    @Test
    void userNameCannotForgeTheAddress() {
        LoginEvent event = parser.parse("Mar  2 09:12:01 web sshd[811]: Failed password for invalid user "
                + "x from 10.0.0.1 port 1 ssh2 from 192.0.2.7 port 4022 ssh2").orElseThrow();
        assertEquals("192.0.2.7", event.address());
    }

    @Test
    void ignoresOtherLinesAndInvalidDates() {
        assertTrue(parser.parse("Mar  2 09:12:01 web cron[1]: job started").isEmpty());
        assertTrue(parser.parse("Feb 31 09:12:01 web sshd[1]: Failed password for a from 192.0.2.7 port 1 ssh2").isEmpty());
        assertTrue(parser.parse("").isEmpty());
    }

    @Test
    void reportsBruteForceOncePerBurst() {
        assertTrue(feed(0, "root", false).isEmpty());
        assertTrue(feed(1, "root", false).isEmpty());
        assertEquals(List.of(Alert.Type.BRUTE_FORCE), feed(2, "root", false));
        assertTrue(feed(3, "root", false).isEmpty());
    }

    @Test
    void slowFailuresAreNotBruteForce() {
        for (int i = 0; i < 20; i++) {
            assertTrue(feed(i * 40, "root", false).isEmpty());
        }
    }

    @Test
    void reportsPasswordSpraying() {
        feed(0, "a", false);
        feed(1, "b", false);
        assertTrue(feed(2, "c", false).contains(Alert.Type.PASSWORD_SPRAY));
    }

    @Test
    void reportsLoginAfterFailures() {
        feed(0, "root", false);
        feed(1, "root", false);
        feed(2, "root", false);
        assertEquals(List.of(Alert.Type.LOGIN_AFTER_FAILURES), feed(3, "root", true));
        assertFalse(feed(4, "root", true).contains(Alert.Type.LOGIN_AFTER_FAILURES));
    }

    @Test
    void rejectsUselessConfiguration() {
        assertThrows(IllegalArgumentException.class, () -> new Detector.Config(Duration.ZERO, 3, 3));
    }
}
