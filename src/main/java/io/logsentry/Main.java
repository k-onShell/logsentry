package io.logsentry;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.io.InputStreamReader;
import java.time.Duration;
import java.time.Year;
import java.util.Optional;

public final class Main {

    private static final String USAGE = """
            Usage: logsentry [options] <auth.log>

              --window <seconds>   Sliding window per address (default: 300)
              --failures <n>       Failures that count as brute force (default: 6)
              --users <n>          Distinct users that count as spraying (default: 5)
              --year <yyyy>        Year for classic syslog timestamps (default: this year)
              --help               Show this help

            Exit codes: 0 no alerts, 1 alerts, 2 error""";

    private Main() {}

    public static void main(String[] args) {
        System.exit(run(args));
    }

    static int run(String[] args) {
        Detector.Config config = Detector.Config.defaults();
        long window = config.window().toSeconds();
        int failures = config.maxFailures();
        int users = config.maxUsers();
        int year = Year.now().getValue();
        String file = null;
        try {
            for (int i = 0; i < args.length; i++) {
                switch (args[i]) {
                    case "--help" -> {
                        System.out.println(USAGE);
                        return 0;
                    }
                    case "--window" -> window = number(args, ++i);
                    case "--failures" -> failures = number(args, ++i);
                    case "--users" -> users = number(args, ++i);
                    case "--year" -> year = number(args, ++i);
                    default -> {
                        if (file != null || args[i].startsWith("--")) {
                            throw new IllegalArgumentException("unexpected argument " + args[i]);
                        }
                        file = args[i];
                    }
                }
            }
            if (file == null) {
                throw new IllegalArgumentException("a log file is required (see --help)");
            }
            config = new Detector.Config(Duration.ofSeconds(window), failures, users);
            return analyze(Path.of(file), new SshLogParser(year), new Detector(config));
        } catch (IllegalArgumentException | IOException error) {
            System.err.println("logsentry: " + error);
            return 2;
        }
    }

    private static int number(String[] args, int index) {
        if (index >= args.length) {
            throw new IllegalArgumentException(args[index - 1] + " needs a value");
        }
        return Integer.parseInt(args[index]);
    }

    private static int analyze(Path file, SshLogParser parser, Detector detector) throws IOException {
        long events = 0;
        long alerts = 0;
        // InputStreamReader replaces invalid bytes. Files.newBufferedReader would
        // throw, so an attacker could stop the analysis with one malformed name.
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(Files.newInputStream(file), StandardCharsets.UTF_8))) {
            for (String line = reader.readLine(); line != null; line = reader.readLine()) {
                Optional<LoginEvent> event = parser.parse(line);
                if (event.isEmpty()) {
                    continue;
                }
                events++;
                for (Alert alert : detector.accept(event.get())) {
                    alerts++;
                    System.out.printf("%s  %-20s %-9s %s  %s%n", alert.time(), alert.type(),
                            alert.type().technique(), alert.address(), printable(alert.detail()));
                }
            }
        }
        System.out.printf("%d alert(s) from %d login attempt(s)%n", alerts, events);
        return alerts > 0 ? 1 : 0;
    }

    /** Stops terminal escape sequences in user names from reaching the screen. */
    private static String printable(String text) {
        return text.replaceAll("\\p{Cntrl}", "?");
    }
}
