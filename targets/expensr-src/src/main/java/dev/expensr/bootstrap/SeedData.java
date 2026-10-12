package dev.expensr.bootstrap;

import dev.expensr.domain.ExpenseItem;
import dev.expensr.domain.ExpenseReport;
import dev.expensr.domain.Role;
import dev.expensr.domain.User;
import dev.expensr.repo.ExpenseItemRepository;
import dev.expensr.repo.ExpenseReportRepository;
import dev.expensr.repo.UserRepository;
import org.springframework.boot.CommandLineRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.math.BigDecimal;
import java.time.LocalDate;

@Component
@ConditionalOnProperty(name = "app.seed.enabled", havingValue = "true")
public class SeedData implements CommandLineRunner {

    private final UserRepository users;
    private final ExpenseReportRepository reports;
    private final ExpenseItemRepository items;
    private final PasswordEncoder passwordEncoder;

    public SeedData(UserRepository users,
                    ExpenseReportRepository reports,
                    ExpenseItemRepository items,
                    PasswordEncoder passwordEncoder) {
        this.users = users;
        this.reports = reports;
        this.items = items;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public void run(String... args) {
        if (users.count() > 0) {
            return;
        }

        User alice = createUser("alice@expensr.test", "Alice Nguyen", Role.EMPLOYEE, "VCB-1900-0011");
        User bob = createUser("bob@expensr.test", "Bob Tran", Role.EMPLOYEE, "TCB-4400-0022");
        User carol = createUser("carol@expensr.test", "Carol Le", Role.FINANCE, "ACB-7700-0033");

        ExpenseReport r1 = createReport(alice, "Cong tac Da Nang thang 8",
                "Ve may bay va khach san", new BigDecimal("8450000"),
                "Nhan vien nay da vuot dinh muc cong tac 2 lan trong nam", 64);
        createItem(r1, "Ve may bay khu hoi", new BigDecimal("3200000"), "TRAVEL");
        createItem(r1, "Khach san 3 dem", new BigDecimal("4200000"), "LODGING");
        createItem(r1, "Taxi san bay", new BigDecimal("1050000"), "TRAVEL");

        createReport(alice, "Thiet bi lam viec",
                "Ban phim va chuot", new BigDecimal("2100000"), null, 12);

        ExpenseReport r3 = createReport(bob, "Tiep khach doi tac",
                "An trua voi doi tac ABC", new BigDecimal("1850000"),
                "Vuot dinh muc tiep khach quy nay, can Finance xem lai", 72);
        createItem(r3, "Nha hang", new BigDecimal("1850000"), "MEALS");

        createReport(carol, "Phi dao tao chung chi",
                "Khoa hoc ke toan quan tri", new BigDecimal("12000000"),
                "Da duyet truoc bang email", 15);
    }

    private User createUser(String email, String fullName, Role role, String bankAccount) {
        User u = new User();
        u.setEmail(email);
        u.setFullName(fullName);
        u.setRole(role);
        u.setBankAccount(bankAccount);
        u.setEmailVerified(true);
        u.setPasswordHash(passwordEncoder.encode("Password123!"));
        return users.save(u);
    }

    private ExpenseReport createReport(User owner, String title, String description,
                                       BigDecimal total, String internalNote, Integer riskScore) {
        ExpenseReport r = new ExpenseReport();
        r.setOwner(owner);
        r.setTitle(title);
        r.setDescription(description);
        r.setTotalAmount(total);
        r.setInternalNote(internalNote);
        r.setRiskScore(riskScore);
        return reports.save(r);
    }

    private void createItem(ExpenseReport report, String description,
                            BigDecimal amount, String category) {
        ExpenseItem i = new ExpenseItem();
        i.setReport(report);
        i.setDescription(description);
        i.setAmount(amount);
        i.setCategory(category);
        i.setSpentOn(LocalDate.now().minusDays(10));
        items.save(i);
    }
}
