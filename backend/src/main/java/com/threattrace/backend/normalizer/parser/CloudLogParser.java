
package com.threattrace.backend.normalizer.parser;

import com.threattrace.backend.ingestion.entity.SecurityEvent;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class CloudLogParser implements LogParser {

    private static final Pattern CLOUD_PATTERN =
            Pattern.compile(
                    "^(\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2})\\s+CLOUD_USER=(\\S+) ACTION=(\\S+) RESOURCE=(\\S+) STATUS=(\\S+)"
            );

    private static final DateTimeFormatter TIMESTAMP_FORMATTER =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    @Override
    public boolean supports(String rawLog) {
        return rawLog.contains("CLOUD_USER=")
                && rawLog.contains("ACTION=");
    }

    @Override
    public SecurityEvent parse(String rawLog) {

        Matcher matcher = CLOUD_PATTERN.matcher(rawLog);

        if (!matcher.find()) {
            throw new IllegalArgumentException("Invalid cloud log");
        }

        String originalTimestamp = matcher.group(1);
        String username = matcher.group(2);
        String action = matcher.group(3);
        String resource = matcher.group(4);
        String status = matcher.group(5);

        LocalDateTime localDateTime =
                LocalDateTime.parse(originalTimestamp, TIMESTAMP_FORMATTER);

        Instant eventTimestamp =
                localDateTime.toInstant(ZoneOffset.UTC);

        SecurityEvent event = new SecurityEvent();

        event.setTimestamp(eventTimestamp);
        event.setSourceType("CLOUD");
        event.setEventType(action);
        event.setUser(username);
        event.setResource(resource);
        event.setOutcome(status);
        event.setRaw(rawLog);

        return event;
    }
}
