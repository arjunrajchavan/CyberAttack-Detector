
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
public class DatabaseLogParser implements LogParser {

    private static final Pattern DATABASE_PATTERN =
            Pattern.compile(
                    "^(\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2})\\s+DB_USER=(\\S+) QUERY=(.*?) STATUS=(\\S+) ROWS=(\\d+)"
            );

    private static final DateTimeFormatter TIMESTAMP_FORMATTER =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    @Override
    public boolean supports(String rawLog) {
        return rawLog.contains("DB_USER=")
                && rawLog.contains("QUERY=");
    }

    @Override
    public SecurityEvent parse(String rawLog) {

        Matcher matcher = DATABASE_PATTERN.matcher(rawLog);

        if (!matcher.find()) {
            throw new IllegalArgumentException("Invalid database log");
        }

        String originalTimestamp = matcher.group(1);
        String username = matcher.group(2);
        String query = matcher.group(3);
        String status = matcher.group(4);
        int rowsCount = Integer.parseInt(matcher.group(5));

        LocalDateTime localDateTime =
                LocalDateTime.parse(originalTimestamp, TIMESTAMP_FORMATTER);

        Instant eventTimestamp =
                localDateTime.toInstant(ZoneOffset.UTC);

        SecurityEvent event = new SecurityEvent();

        event.setTimestamp(eventTimestamp);
        event.setSourceType("DATABASE");
        event.setEventType("DATABASE_QUERY");
        event.setUser(username);
        event.setResource(query);
        event.setOutcome(status);
        event.setRowsCount(rowsCount);
        event.setRaw(rawLog);

        return event;
    }
}
