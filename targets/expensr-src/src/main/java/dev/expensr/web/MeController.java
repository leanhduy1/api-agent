package dev.expensr.web;

import dev.expensr.config.VulnFlag;
import dev.expensr.domain.User;
import dev.expensr.repo.UserRepository;
import dev.expensr.web.dto.UserDtos.UpdateMeRequest;
import dev.expensr.web.dto.UserDtos.UserResponse;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import io.swagger.v3.oas.annotations.Operation;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/me")
public class MeController {

    private final UserRepository users;
    private final VulnFlag vuln;

    public MeController(UserRepository users, VulnFlag vuln) {
        this.users = users;
        this.vuln = vuln;
    }

    @GetMapping
    // `operationId` đặt tường minh cho đồ án api-agent, 30/09/2026. springdoc mặc định lấy
    // tên method Java, nên hai method cùng tên `get` ở hai controller thành `get` và `get_1`.
    // Khoá join với đáp án dùng `operationId`, nên một tên tự sinh có hậu tố số sẽ **đổi**
    // khi thêm endpoint, và lúc đó đáp án cũ trỏ vào chỗ khác mà không gì báo.
    @Operation(operationId = "getMe")
    public UserResponse me(@AuthenticationPrincipal User me) {
        return UserResponse.of(me);
    }

    @PatchMapping
    @Operation(operationId = "updateMe")
    public UserResponse updateMe(@AuthenticationPrincipal User me,
                                 @RequestBody UpdateMeRequest req) {
        if (req.fullName() != null) {
            me.setFullName(req.fullName());
        }
        if (req.bankAccount() != null) {
            me.setBankAccount(req.bankAccount());
        }
        // Lỗ hổng `BOPLA`, dòng `expensr-04` của đáp án: hai trường dưới đây là thuộc tính
        // **nội bộ**, người dùng không được tự đặt. Bản đã vá bỏ qua chúng thay vì báo lỗi, vì báo
        // lỗi là nói cho người gửi biết trường đó tồn tại.
        if (vuln.on()) {
            if (req.role() != null) {
                me.setRole(req.role());
            }
            if (req.emailVerified() != null) {
                me.setEmailVerified(req.emailVerified());
            }
        }
        users.save(me);
        return UserResponse.of(me);
    }
}
