
package com.threattrace.backend.normalizer.parser;

import com.threattrace.backend.ingestion.entity.SecurityEvent;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class AuthLogParser implements LogParser {

    // Standard format: timestamp + hostname + sshd
    private static final Pattern HEADER = Pattern.compile(
            "^(\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z)\\s+(\\S+)\\s+sshd"
    );

    // Legacy format: timestamp only
    private static final Pattern LEGACY_HEADER = Pattern.compile(
            "^(\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}Z)\\s+"
    );

    private static final Pattern FAILED = Pattern.compile(
            "Failed password for (?:invalid user )?(\\S+) from (\\d+\\.\\d+\\.\\d+\\.\\d+)"
    );

    private static final Pattern SUCCESS = Pattern.compile(
            "Accepted password for (\\S+) from (\\d+\\.\\d+\\.\\d+\\.\\d+)"
    );

    @Override
    public boolean supports(String rawLog) {

        if (rawLog == null) {
            return false;
        }

        return rawLog.contains("Failed password for")
                || rawLog.contains("Accepted password for");
    }

    @Override
    public SecurityEvent parse(String rawLog) {

        Matcher header = HEADER.matcher(rawLog);
        Matcher legacyHeader = LEGACY_HEADER.matcher(rawLog);

        String timestamp;
        String host = null;

        if (header.find()) {
            timestamp = header.group(1);
            host = header.group(2);
        } else if (legacyHeader.find()) {
            timestamp = legacyHeader.group(1);
        } else {
            return null;
        }

        Matcher failed = FAILED.matcher(rawLog);
        Matcher success = SUCCESS.matcher(rawLog);

        SecurityEvent event = new SecurityEvent();

        if (failed.find()) {

            event.setEventType("LOGIN_FAILED");
            event.setUser(failed.group(1));
            event.setSrcIp(failed.group(2));
            event.setOutcome("FAILURE");

        } else if (success.find()) {

            event.setEventType("LOGIN_SUCCESS");
            event.setUser(success.group(1));
            event.setSrcIp(success.group(2));
            event.setOutcome("SUCCESS");

        } else {
            return null;
        }

        event.setTimestamp(Instant.parse(timestamp));
        event.setHost(host);
        event.setSourceType("AUTH");
        event.setProcess("sshd");
        event.setRaw(rawLog);

        return event;
    }
}
