# LogSentry

A detection engine for SSH logs, written in Java 17 with no runtime dependencies.

## Detections

| Alert | Trigger | MITRE ATT&CK |
| --- | --- | --- |
| `BRUTE_FORCE` | Many failed logins from one address | T1110.001 |
| `PASSWORD_SPRAY` | Failures for many different users from one address | T1110.003 |
| `LOGIN_AFTER_FAILURES` | A login succeeds right after a burst of failures | T1078 |

Each rule uses a sliding time window per address and alerts once per burst.

## Usage

Requires JDK 17 and Maven.

```sh
mvn package
java -jar target/logsentry.jar --year 2026 samples/auth.log
java -jar target/logsentry.jar --window 600 --failures 10 /var/log/auth.log
```

Exit codes: `0` no alerts, `1` alerts, `2` error.

## Design notes

Attackers choose the user names that appear in the log. A name such as
`x from 10.0.0.1 port 1 ssh2` could make a naive parser blame the wrong
address. LogSentry anchors its pattern to the end of the line, and a test
covers this case. Control characters are removed before printing.

## Limitations

- Reads OpenSSH messages only, with classic syslog or ISO 8601 timestamps
- Classic timestamps have no year, so one file must not span New Year
- Attacks spread over many addresses are not correlated
- Collapsed lines ("message repeated 5 times") are ignored

## Tests

```sh
mvn test
```

## License

MIT
