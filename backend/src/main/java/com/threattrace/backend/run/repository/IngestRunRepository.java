package com.threattrace.backend.run.repository;

import com.threattrace.backend.run.entity.IngestRun;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface IngestRunRepository extends JpaRepository<IngestRun, String> {

    List<IngestRun> findAllByOrderByCreatedAtDesc();

    Optional<IngestRun> findFirstByOrderByCreatedAtDesc();
}
