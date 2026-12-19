
package com.threattrace.backend.normalizer.parser;

import com.threattrace.backend.ingestion.entity.SecurityEvent;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class WebLogParser implements LogParser {

    private static final Pattern WEB_LOG_PATTERN =
            Pattern.compile(
                    "^(\\S+)\\s+\\S+\\s+\\S+\\s+\\[([^]]+)]\\s+\"(\\S+)\\s+(\\S+)\\s+HTTP/\\S+\"\\s+(\\d{3})\\s+\\d+"
            );

    private static final DateTimeFormatter WEB_TIMESTAMP_FORMATTER =
            DateTimeFormatter.ofPattern(
                    "dd/MMM/yyyy:HH:mm:ss Z",
                    Locale.ENGLISH
            );

    @Override
    public boolean supports(String rawLog) {
        return rawLog != null && WEB_LOG_PATTERN.matcher(rawLog).find();
    }

    @Override
    public SecurityEvent parse(String rawLog) {

        Matcher matcher = WEB_LOG_PATTERN.matcher(rawLog);

        if (!matcher.find()) {
            throw new IllegalArgumentException("Invalid web access log");
        }

        String sourceIp = matcher.group(1);
        String originalTimestamp = matcher.group(2);
        String method = matcher.group(3);
        String resource = matcher.group(4);
        int statusCode = Integer.parseInt(matcher.group(5));

        Instant eventTimestamp = ZonedDateTime.parse(
                originalTimestamp,
                WEB_TIMESTAMP_FORMATTER
        ).toInstant();

        SecurityEvent event = new SecurityEvent();

        event.setTimestamp(eventTimestamp);
        event.setSourceType("WEB");
        event.setEventType("WEB_REQUEST");
        event.setSrcIp(sourceIp);
        event.setHttpMethod(method);
        event.setStatusCode(statusCode);
        event.setResource(resource);
        event.setProcess("nginx");
        event.setOutcome(statusCode >= 400 ? "FAILURE" : "SUCCESS");
        event.setRaw(rawLog);

        return event;
    }
}
