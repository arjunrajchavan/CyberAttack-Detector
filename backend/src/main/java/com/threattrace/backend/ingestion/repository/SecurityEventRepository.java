package com.threattrace.backend.ingestion.repository;

import com.threattrace.backend.ingestion.entity.SecurityEvent;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface SecurityEventRepository extends JpaRepository<SecurityEvent, UUID> {

    @Query("""
            select event from SecurityEvent event
            where (:runId is null or event.runId = :runId)
              and (:sourceType is null or upper(event.sourceType) = :sourceType)
              and (:fromTime is null or event.timestamp >= :fromTime)
              and (:toExclusive is null or event.timestamp < :toExclusive)
              and (:needle is null
                   or lower(coalesce(event.user, '')) like concat('%', :needle, '%')
                   or lower(coalesce(event.srcIp, '')) like concat('%', :needle, '%')
                   or lower(coalesce(event.host, '')) like concat('%', :needle, '%')
                   or lower(coalesce(event.process, '')) like concat('%', :needle, '%')
                   or lower(coalesce(event.resource, '')) like concat('%', :needle, '%')
                   or lower(coalesce(event.eventType, '')) like concat('%', :needle, '%')
                   or lower(coalesce(event.raw, '')) like concat('%', :needle, '%'))
            """)
    Page<SecurityEvent> search(
            @Param("runId") String runId,
            @Param("sourceType") String sourceType,
            @Param("fromTime") java.time.Instant fromTime,
            @Param("toExclusive") java.time.Instant toExclusive,
            @Param("needle") String needle,
            Pageable pageable
    );

    @Query("""
            select distinct upper(event.sourceType) from SecurityEvent event
            where (:runId is null or event.runId = :runId)
            order by upper(event.sourceType)
            """)
    List<String> findDistinctSourceTypes(@Param("runId") String runId);

    long countByRunId(String runId);

    Page<SecurityEvent> findByRunId(String runId, Pageable pageable);

    Page<SecurityEvent> findByRunIdAndSourceType(String runId, String sourceType, Pageable pageable);

    Page<SecurityEvent> findBySourceType(String sourceType, Pageable pageable);

    List<SecurityEvent> findByRunId(String runId, Sort sort);

    List<SecurityEvent> findByRunIdAndSourceType(String runId, String sourceType, Sort sort);

    List<SecurityEvent> findBySourceType(String sourceType, Sort sort);
}
