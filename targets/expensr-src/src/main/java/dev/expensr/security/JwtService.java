package dev.expensr.security;

import dev.expensr.domain.User;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;

@Service
public class JwtService {

    private final SecretKey key;
    private final long accessTtlSeconds;

    /**
     * Lỗ hổng {@code BROKEN_AUTH}, dòng {@code expensr-15} của đáp án. Thêm ngày 04/10/2026.
     *
     * <p>Bản có lỗ hổng ký bằng khoá **nằm trong repo**: {@code application.yml:35} khai
     * {@code secret: ${JWT_SECRET:dev-only-secret-change-me-please-at-least-32-bytes}}, và
     * {@code docker-compose.yml} **không** ghi đè biến đó, kiểm bằng
     * {@code docker exec expensr-src-api-1 printenv | grep -i jwt} ra rỗng. Nên ai đọc repo cũng
     * ký được một token hợp lệ.
     *
     * <p>Đo được ngày 04/10/2026, tự ký một token bằng đúng khoá đó:
     *
     * <pre>
     * token tu ky vai FINANCE, GET /api/v1/me -> 200 {"id":1,"email":"alice@expensr.test",...}
     * </pre>
     *
     * <p>Một chỗ phải ghi vì nó dễ đọc sai: lần thử đầu dùng {@code HS256} và nhận **401**. Chỉ
     * {@code HS384} đúng hình dạng payload mới qua, vì {@code Keys.hmacShaKeyFor} chọn thuật toán
     * theo **độ dài khoá**, và khoá mặc định 49 byte cho ra HS384. Nên một lượt dò kết luận "không
     * khai thác được" sau một lần thử HS256 sẽ kết luận **sai**.
     *
     * <p>Bản đã vá sinh khoá **ngẫu nhiên lúc khởi động** nếu {@code JWT_SECRET} không được khai.
     * Chọn cách đó chứ gõ một khoá mạnh vào repo, vì một khoá mạnh **trong repo** vẫn là một khoá
     * ai cũng đọc được: nó chỉ dài hơn, không bí mật hơn. Hệ quả phải biết, và nó không sao với
     * đồ án: token không sống qua một lần khởi động lại, mà mỗi run của harness đăng nhập lại từ
     * đầu.
     *
     * <p>Vì sao không đặt sau một biến môi trường thứ hai: {@code ErrorAttributesTheoCo} đã ghi lý
     * do đó, một biến thứ hai nghĩa là dựng bản đã vá mà quên biến đó thì được một bản nửa vá. Một
     * cờ, một nguồn sự thật.
     */
    public JwtService(@Value("${app.jwt.secret}") String secret,
                      @Value("${app.jwt.access-token-ttl-seconds}") long accessTtlSeconds,
                      dev.expensr.config.VulnFlag vuln) {
        String dung = secret;
        if (!vuln.on() && KHOA_YEU_TRONG_REPO.equals(secret)) {
            byte[] ngau_nhien = new byte[48];
            new java.security.SecureRandom().nextBytes(ngau_nhien);
            dung = java.util.Base64.getEncoder().encodeToString(ngau_nhien);
        }
        this.key = Keys.hmacShaKeyFor(dung.getBytes(StandardCharsets.UTF_8));
        this.accessTtlSeconds = accessTtlSeconds;
    }

    /**
     * Giá trị mặc định của {@code app.jwt.secret} trong {@code application.yml}.
     *
     * <p>So **đúng chuỗi này** chứ chỉ xem cờ, để một lần khai {@code JWT_SECRET} thật từ bên ngoài
     * vẫn được tôn trọng ở **cả hai** bản. Nếu chỉ xem cờ thì bản đã vá sẽ ném bỏ một khoá do người
     * vận hành khai, và đó là một hành vi khó đọc.
     */
    private static final String KHOA_YEU_TRONG_REPO =
            "dev-only-secret-change-me-please-at-least-32-bytes";

    public long getAccessTtlSeconds() {
        return accessTtlSeconds;
    }

    public String issueAccessToken(User user) {
        Instant now = Instant.now();
        return Jwts.builder()
                .subject(String.valueOf(user.getId()))
                .claim("email", user.getEmail())
                .claim("role", user.getRole().name())
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(accessTtlSeconds)))
                .signWith(key)
                .compact();
    }

    /**
     * Trả về userId nếu token hợp lệ, ném exception nếu chữ ký sai hoặc token hết hạn.
     */
    public Long parseUserId(String token) {
        Claims claims = Jwts.parser()
                .verifyWith(key)
                .build()
                .parseSignedClaims(token)
                .getPayload();
        return Long.valueOf(claims.getSubject());
    }
}
