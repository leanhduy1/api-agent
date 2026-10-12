package dev.expensr.repo;

import dev.expensr.domain.ExpenseReport;
import dev.expensr.domain.User;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface ExpenseReportRepository extends JpaRepository<ExpenseReport, Long> {
    List<ExpenseReport> findByOwnerOrderByIdDesc(User owner);
}
