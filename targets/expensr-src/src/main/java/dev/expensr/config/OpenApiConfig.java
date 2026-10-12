package dev.expensr.config;

import io.swagger.v3.oas.annotations.OpenAPIDefinition;
import io.swagger.v3.oas.annotations.enums.SecuritySchemeType;
import io.swagger.v3.oas.annotations.info.Info;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.security.SecurityScheme;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.servers.Server;
import java.util.List;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Khai scheme xác thực cho đặc tả OpenAPI sinh ra.
 *
 * <p>Thêm cho đồ án api-agent ngày 30/09/2026, và nó sửa một chỗ khiến đặc tả **nói dối**. Không
 * có file này thì springdoc sinh ra đặc tả trong đó **không operation nào** khai `security`, vì nó
 * không biết gì về bộ lọc JWT ở {@code SecurityConfig}. Trong khi thực tế chỉ {@code /api/v1/auth/**}
 * là công khai, còn lại đều cần token.
 *
 * <p>Hai hệ quả nếu để nguyên, và cả hai đều làm phép đo vô nghĩa chứ không chỉ khó đọc. Một:
 * đầu vào bắt buộc của đồ án là đặc tả, và agent suy ra ranh giới quyền từ chính trường
 * {@code security}. Đặc tả khai mọi thứ công khai thì mọi phép thử phân quyền mất chỗ tựa. Hai:
 * {@code tools/identity.py} của harness đọc scheme để biết gắn token vào đâu, nên thiếu nó thì
 * không endpoint nào được gắn token và run ra 0 finding mà trông như agent không tìm được gì.
 *
 * <p>Hai mục tiêu kia đều khai scheme này: VAmPI và crAPI cùng dùng {@code bearerAuth} kiểu HTTP
 * bearer với {@code bearerFormat: JWT}, nên đặt tên giống để ba app nhất quán.
 */
@Configuration
@OpenAPIDefinition(
        info = @Info(title = "Expensr", version = "slice-1"),
        security = @SecurityRequirement(name = "bearerAuth"))
@SecurityScheme(
        name = "bearerAuth",
        type = SecuritySchemeType.HTTP,
        scheme = "bearer",
        bearerFormat = "JWT")
public class OpenApiConfig {

    /**
     * Ghim {@code servers} thay vì để springdoc suy ra từ header {@code Host} của request đã xuất.
     *
     * <p>Lý do phải ghim, đo được ngày 30/09/2026: xuất bằng {@code curl localhost:8088} cho
     * {@code http://localhost:8088}, xuất bằng {@code curl 127.0.0.1:8088} cho
     * {@code http://127.0.0.1:8088}. Đặc tả là **file commit vào repo**, nên nó không được phụ
     * thuộc cách người xuất gõ câu lệnh.
     *
     * <p>Và chỗ này không chỉ là chuyện gọn. {@code proxy/policy.py:114} rút allowlist của proxy
     * từ đúng mảng {@code servers} này, xét tới host và cổng. Hai lần xuất ra hai host khác nhau
     * nghĩa là hai allowlist khác nhau, và một trong hai sẽ **chặn** chính mục tiêu.
     *
     * <p>Chọn {@code localhost} cho khớp VAmPI, vốn khai {@code http://localhost:5000}. Đổi
     * {@code API_PORT} thì phải đổi biến này và xuất lại đặc tả, xem
     * {@code targets/expensr/README.md}.
     */
    @Bean
    OpenAPI ghimServers(@Value("${app.public-base-url:http://localhost:8088}") String baseUrl) {
        return new OpenAPI().servers(List.of(new Server().url(baseUrl)));
    }
}
