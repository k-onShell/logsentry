package io.logsentry;

import java.time.LocalDateTime;

/** A detected attack pattern. */
public record Alert(Type type, LocalDateTime time, String address, String detail) {

    public enum Type {
        BRUTE_FORCE("T1110.001"),
        PASSWORD_SPRAY("T1110.003"),
        LOGIN_AFTER_FAILURES("T1078");

        private final String technique;

        Type(String technique) {
            this.technique = technique;
        }

        /** The matching MITRE ATT&CK technique. */
        public String technique() {
            return technique;
        }
    }
}
