package com.threattrace.backend.run.repository;

import com.threattrace.backend.run.entity.RunRiskSample;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface RunRiskSampleRepository extends JpaRepository<RunRiskSample, UUID> {

    List<RunRiskSample> findByRunIdOrderByObservedAtAscIdAsc(String runId);
}
