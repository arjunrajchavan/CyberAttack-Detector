
package com.threattrace.backend.normalizer.parser;

import com.threattrace.backend.ingestion.entity.SecurityEvent;
import org.springframework.stereotype.Component;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class SimulatorLogParser implements LogParser {

    private static final DateTimeFormatter WEB_FORMAT =
            DateTimeFormatter.ofPattern(
                    "dd/MMM/yyyy:HH:mm:ss",
                    Locale.ENGLISH
            );

    private static final DateTimeFormatter DATE_FORMAT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    @Override
    public boolean supports(String rawLog) {
        if (rawLog == null) {
            return false;
        }

        return rawLog.startsWith("AUTH ")
                || rawLog.startsWith("WEB ")
                || rawLog.startsWith("ENDPOINT ")
                || rawLog.startsWith("DATABASE ")
                || rawLog.startsWith("CLOUD ");
    }

    @Override
    public SecurityEvent parse(String rawLog) {

        if (rawLog.startsWith("AUTH ")) {
            return parseAuth(rawLog);
        }

        if (rawLog.startsWith("WEB ")) {
            return parseWeb(rawLog);
        }

        if (rawLog.startsWith("ENDPOINT ")) {
            return parseEndpoint(rawLog);
        }

        if (rawLog.startsWith("DATABASE ")) {
            return parseDatabase(rawLog);
        }

        if (rawLog.startsWith("CLOUD ")) {
            return parseCloud(rawLog);
        }

        return null;
    }

    private SecurityEvent parseAuth(String raw) {

        Pattern header = Pattern.compile(
                "^AUTH (\\S+) (\\S+) sshd"
        );

        Pattern failed = Pattern.compile(
                "Failed password for (?:invalid user )?(\\S+) from (\\d+\\.\\d+\\.\\d+\\.\\d+)"
        );

        Pattern success = Pattern.compile(
                "Accepted password for (\\S+) from (\\d+\\.\\d+\\.\\d+\\.\\d+)"
        );

        Matcher h = header.matcher(raw);
        Matcher f = failed.matcher(raw);
        Matcher s = success.matcher(raw);

        if (!h.find()) {
            return null;
        }

        SecurityEvent event = new SecurityEvent();

        event.setTimestamp(Instant.parse(h.group(1)));
        event.setHost(h.group(2));
        event.setSourceType("AUTH");
        event.setProcess("sshd");

        if (f.find()) {
            event.setEventType("LOGIN_FAILED");
            event.setUser(f.group(1));
            event.setSrcIp(f.group(2));
            event.setOutcome("FAILURE");

        } else if (s.find()) {
            event.setEventType("LOGIN_SUCCESS");
            event.setUser(s.group(1));
            event.setSrcIp(s.group(2));
            event.setOutcome("SUCCESS");

        } else {
            return null;
        }

        event.setRaw(raw);
        return event;
    }

    private SecurityEvent parseWeb(String raw) {

        Pattern pattern = Pattern.compile(
                "^WEB (\\S+) \\S+ \\S+ \\[([^]]+)] \"(\\S+) (\\S+) HTTP/\\S+\" (\\d{3}) \\d+"
        );

        Matcher m = pattern.matcher(raw);

        if (!m.find()) {
            return null;
        }

        int status = Integer.parseInt(m.group(5));

        String timestamp = m.group(2).trim();

        Instant time;

        try {
            time = ZonedDateTime.parse(
                    timestamp,
                    DateTimeFormatter.ofPattern(
                            "dd/MMM/yyyy:HH:mm:ss Z",
                            Locale.ENGLISH
                    )
            ).toInstant();

        } catch (Exception ex) {
            time = LocalDateTime.parse(
                    timestamp,
                    WEB_FORMAT
            ).toInstant(ZoneOffset.UTC);
        }

        SecurityEvent event = new SecurityEvent();

        event.setTimestamp(time);
        event.setSourceType("WEB");
        event.setEventType("WEB_REQUEST");
        event.setSrcIp(m.group(1));
        event.setHttpMethod(m.group(3));
        event.setResource(m.group(4));
        event.setStatusCode(status);
        event.setProcess("nginx");
        event.setOutcome(status >= 400 ? "FAILURE" : "SUCCESS");
        event.setRaw(raw);

        return event;
    }

    private SecurityEvent parseEndpoint(String raw) {

        Pattern pattern = Pattern.compile(
                "^ENDPOINT (\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2}) HOST=(\\S+) USER=(\\S+) PROCESS=(\\S+) ACTION=(\\S+)"
        );

        Matcher m = pattern.matcher(raw);

        if (!m.find()) {
            return null;
        }

        SecurityEvent event = new SecurityEvent();

        event.setTimestamp(
                LocalDateTime.parse(m.group(1), DATE_FORMAT)
                        .toInstant(ZoneOffset.UTC)
        );

        event.setSourceType("ENDPOINT");
        event.setHost(m.group(2));
        event.setUser(m.group(3));
        event.setProcess(m.group(4));
        event.setEventType(m.group(5));
        event.setRaw(raw);

        return event;
    }

    private SecurityEvent parseDatabase(String raw) {

        Pattern pattern = Pattern.compile(
                "^DATABASE (\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2}) DB_USER=(\\S+) QUERY=(.*?) STATUS=(\\S+) ROWS=(\\d+)"
        );

        Matcher m = pattern.matcher(raw);

        if (!m.find()) {
            return null;
        }

        SecurityEvent event = new SecurityEvent();

        event.setTimestamp(
                LocalDateTime.parse(m.group(1), DATE_FORMAT)
                        .toInstant(ZoneOffset.UTC)
        );

        event.setSourceType("DATABASE");
        event.setEventType("DATABASE_QUERY");
        event.setUser(m.group(2));
        event.setResource(m.group(3));
        event.setOutcome(m.group(4));
        event.setRowsCount(Integer.parseInt(m.group(5)));
        event.setRaw(raw);

        return event;
    }

    private SecurityEvent parseCloud(String raw) {

        Pattern pattern = Pattern.compile(
                "^CLOUD (\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2}) CLOUD_USER=(\\S+) ACTION=(\\S+) RESOURCE=(\\S+) STATUS=(\\S+)"
        );

        Matcher m = pattern.matcher(raw);

        if (!m.find()) {
            return null;
        }

        SecurityEvent event = new SecurityEvent();

        event.setTimestamp(
                LocalDateTime.parse(m.group(1), DATE_FORMAT)
                        .toInstant(ZoneOffset.UTC)
        );

        event.setSourceType("CLOUD");
        event.setEventType(m.group(3));
        event.setUser(m.group(2));
        event.setResource(m.group(4));
        event.setOutcome(m.group(5));
        event.setRaw(raw);

        return event;
    }
}
