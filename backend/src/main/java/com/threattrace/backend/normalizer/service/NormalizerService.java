
package com.threattrace.backend.normalizer.service;

import com.threattrace.backend.ingestion.entity.SecurityEvent;
import com.threattrace.backend.normalizer.parser.LogParser;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

@Service
public class NormalizerService {

    private static final Logger log =
            LoggerFactory.getLogger(NormalizerService.class);

    private final List<LogParser> parsers;

    public NormalizerService(List<LogParser> parsers) {
        this.parsers = parsers;
    }

    public Optional<SecurityEvent> normalize(String rawLog) {

        for (LogParser parser : parsers) {
            try {
                if (parser.supports(rawLog)) {

                    SecurityEvent event = parser.parse(rawLog);

                    if (event != null) {
                        return Optional.of(event);
                    }
                }

            } catch (Exception ex) {
                log.warn(
                        "Parser {} failed to process a log",
                        parser.getClass().getSimpleName(),
                        ex
                );
            }
        }

        log.debug("No parser matched the incoming log");
        return Optional.empty();
    }

    public NormalizationResult normalizeBatch(
            List<String> rawLogs,
            String runId
    ) {

        List<SecurityEvent> events = new ArrayList<>();
        int skipped = 0;

        for (String raw : rawLogs) {

            Optional<SecurityEvent> result = normalize(raw);

            if (result.isPresent()) {

                SecurityEvent event = result.get();
                event.setRunId(runId);

                events.add(event);

            } else {
                skipped++;
            }
        }

        return new NormalizationResult(events, skipped);
    }

    public record NormalizationResult(
            List<SecurityEvent> events,
            int skipped
    ) {}
}
