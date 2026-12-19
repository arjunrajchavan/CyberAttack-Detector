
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
public class EndpointLogParser implements LogParser {

    private static final Pattern ENDPOINT_PATTERN =
            Pattern.compile(
                    "^(\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2})\\s+HOST=(\\S+) USER=(\\S+) PROCESS=(\\S+) ACTION=(\\S+)"
            );

    private static final DateTimeFormatter TIMESTAMP_FORMATTER =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    @Override
    public boolean supports(String rawLog) {
        if (rawLog == null) {
            return false;
        }

        return ENDPOINT_PATTERN.matcher(rawLog).find();
    }
    @Override
    public SecurityEvent parse(String rawLog) {

        Matcher matcher = ENDPOINT_PATTERN.matcher(rawLog);

        if (!matcher.find()) {
            throw new IllegalArgumentException("Invalid endpoint log");
        }

        String originalTimestamp = matcher.group(1);
        String host = matcher.group(2);
        String username = matcher.group(3);
        String process = matcher.group(4);
        String action = matcher.group(5);

        LocalDateTime localDateTime =
                LocalDateTime.parse(originalTimestamp, TIMESTAMP_FORMATTER);

        Instant eventTimestamp =
                localDateTime.toInstant(ZoneOffset.UTC);

        SecurityEvent event = new SecurityEvent();

        event.setTimestamp(eventTimestamp);
        event.setSourceType("ENDPOINT");
        event.setEventType(action);
        event.setHost(host);
        event.setUser(username);
        event.setProcess(process);
        event.setRaw(rawLog);

        return event;
    }
}
