package dev.expensr.domain;

/**
 * Trạng thái của một expense report.
 *
 * Slice 1 mới chỉ dùng DRAFT. Các trạng thái còn lại đã có mặt vì state machine
 * trong target/SPEC.md là cố định từ đầu, slice 3 sẽ nối chúng lại với nhau.
 */
public enum ReportStatus {
    DRAFT,
    SUBMITTED,
    MANAGER_APPROVED,
    FINANCE_APPROVED,
    PAID,
    REJECTED,
    CANCELLED
}
