package io.logsentry;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Finds attack patterns in a chronological stream of login attempts, using a
 * sliding time window per source address.
 */
public final class Detector {

    /**
     * @param window how long a failed attempt stays relevant
     * @param maxFailures failures within the window that count as brute force
     * @param maxUsers distinct users within the window that count as spraying
     */
    public record Config(Duration window, int maxFailures, int maxUsers) {
        public Config {
            if (window.isNegative() || window.isZero() || maxFailures < 2 || maxUsers < 2) {
                throw new IllegalArgumentException("window must be positive and thresholds at least 2");
            }
        }

        public static Config defaults() {
            return new Config(Duration.ofMinutes(5), 6, 5);
        }
    }

    private static final class Source {
        final Deque<LoginEvent> failures = new ArrayDeque<>();
        // Alerts already raised for the current burst of failures.
        final Set<Alert.Type> raised = EnumSet.noneOf(Alert.Type.class);
    }

    private final Config config;
    private final Map<String, Source> sources = new HashMap<>();

    public Detector(Config config) {
        this.config = config;
    }

    /** Processes one event and returns the alerts it triggers. */
    public List<Alert> accept(LoginEvent event) {
        Source source = sources.computeIfAbsent(event.address(), address -> new Source());
        LocalDateTime cutoff = event.time().minus(config.window());
        while (!source.failures.isEmpty() && source.failures.peekFirst().time().isBefore(cutoff)) {
            source.failures.removeFirst();
        }
        if (source.failures.isEmpty()) {
            source.raised.clear();
        }

        List<Alert> alerts = new ArrayList<>();
        if (event.success()) {
            if (source.failures.size() >= config.maxFailures()) {
                alerts.add(new Alert(Alert.Type.LOGIN_AFTER_FAILURES, event.time(), event.address(),
                        "user " + event.user() + " logged in after " + source.failures.size() + " failures"));
            }
            sources.remove(event.address());
            return alerts;
        }

        source.failures.addLast(event);
        if (source.failures.size() >= config.maxFailures() && source.raised.add(Alert.Type.BRUTE_FORCE)) {
            alerts.add(new Alert(Alert.Type.BRUTE_FORCE, event.time(), event.address(),
                    source.failures.size() + " failures within " + config.window().toSeconds() + "s"));
        }
        long users = source.failures.stream().map(LoginEvent::user).distinct().count();
        if (users >= config.maxUsers() && source.raised.add(Alert.Type.PASSWORD_SPRAY)) {
            alerts.add(new Alert(Alert.Type.PASSWORD_SPRAY, event.time(), event.address(),
                    users + " different users within " + config.window().toSeconds() + "s"));
        }
        return alerts;
    }
}
