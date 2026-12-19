
package com.threattrace.backend.normalizer.parser;

import com.threattrace.backend.ingestion.entity.SecurityEvent;

public interface LogParser {

    boolean supports(String rawLog);

    SecurityEvent parse(String rawLog);
}
