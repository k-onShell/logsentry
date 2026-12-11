package io.logsentry;

import java.time.LocalDateTime;

/** One SSH login attempt. */
public record LoginEvent(LocalDateTime time, String user, String address, boolean success) {}
