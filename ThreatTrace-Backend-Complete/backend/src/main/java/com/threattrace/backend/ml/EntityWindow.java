package com.threattrace.backend.ml;

import java.time.Instant;
import java.util.Map;

/** One entity (a username, or an IP for web traffic) in one UTC hour, with its 8 features. */
public record EntityWindow(String entity, Instant windowStart, Map<String, Double> features) {}
