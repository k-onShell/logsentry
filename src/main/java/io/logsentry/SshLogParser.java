package io.logsentry;

import java.time.DateTimeException;
import java.time.LocalDateTime;
import java.time.Month;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Parses OpenSSH lines from auth.log or secure. */
public final class SshLogParser {

    private static final List<String> MONTHS =
            List.of("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec");

    private static final Pattern LINE = Pattern.compile(
            "^(?:(?<month>[A-Z][a-z]{2}) +(?<day>\\d{1,2}) (?<h>\\d{2}):(?<m>\\d{2}):(?<s>\\d{2})"
                    + "|(?<iso>\\d{4}-\\d{2}-\\d{2}T\\S+))"
                    + " \\S+ sshd(?:-session)?\\[\\d+\\]: (?<message>.*)$");

    // The user name is chosen by the attacker and may contain " from 1.2.3.4".
    // A greedy group anchored to the end of the line finds the real address.
    private static final Pattern LOGIN = Pattern.compile(
            "^(?<result>Failed|Accepted) \\S+ for (?:invalid user )?(?<user>.*)"
                    + " from (?<address>\\S+) port \\d+(?: ssh2)?(?:: .*)?$");

    private final int year;

    /** @param year used for classic syslog timestamps, which do not contain one */
    public SshLogParser(int year) {
        this.year = year;
    }

    /** Returns the login attempt described by a line, or empty for any other line. */
    public Optional<LoginEvent> parse(String line) {
        Matcher outer = LINE.matcher(line);
        if (!outer.matches()) {
            return Optional.empty();
        }
        Matcher login = LOGIN.matcher(outer.group("message"));
        if (!login.matches()) {
            return Optional.empty();
        }
        try {
            return Optional.of(new LoginEvent(
                    timestamp(outer),
                    login.group("user"),
                    login.group("address"),
                    login.group("result").equals("Accepted")));
        } catch (DateTimeException invalidDate) {
            return Optional.empty();
        }
    }

    private LocalDateTime timestamp(Matcher matcher) {
        if (matcher.group("iso") != null) {
            return OffsetDateTime.parse(matcher.group("iso")).toLocalDateTime();
        }
        int month = MONTHS.indexOf(matcher.group("month")) + 1; // 0 is rejected by Month.of
        return LocalDateTime.of(
                year,
                Month.of(month),
                Integer.parseInt(matcher.group("day")),
                Integer.parseInt(matcher.group("h")),
                Integer.parseInt(matcher.group("m")),
                Integer.parseInt(matcher.group("s")));
    }
}
