package dev.expensr.web;

import dev.expensr.domain.RefreshToken;
import dev.expensr.domain.User;
import dev.expensr.repo.RefreshTokenRepository;
import dev.expensr.repo.UserRepository;
import dev.expensr.security.JwtService;
import dev.expensr.web.dto.AuthDtos.*;
import dev.expensr.web.dto.UserDtos.UserResponse;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirements;
import org.springframework.web.bind.annotation.*;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;

@RestController
@RequestMapping("/api/v1/auth")
public class AuthController {

    private final UserRepository users;
    private final RefreshTokenRepository refreshTokens;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final long refreshTtlSeconds;
    private final SecureRandom random = new SecureRandom();

    public AuthController(UserRepository users,
                          RefreshTokenRepository refreshTokens,
                          PasswordEncoder passwordEncoder,
                          JwtService jwtService,
                          @Value("${app.jwt.refresh-token-ttl-seconds}") long refreshTtlSeconds) {
        this.users = users;
        this.refreshTokens = refreshTokens;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.refreshTtlSeconds = refreshTtlSeconds;
    }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    // `operationId` đặt tường minh cho đồ án api-agent, 30/09/2026. springdoc mặc định lấy
    // tên method Java, nên hai method cùng tên `get` ở hai controller thành `get` và `get_1`.
    // Khoá join với đáp án dùng `operationId`, nên một tên tự sinh có hậu tố số sẽ **đổi**
    // khi thêm endpoint, và lúc đó đáp án cũ trỏ vào chỗ khác mà không gì báo.
    // `security` rỗng: ba operation này là **công khai có chủ ý**, và đặc tả phải

    // nói ra chuyện đó. Thiếu nó thì chúng thừa hưởng yêu cầu bearer ở mức gốc, và

    // một 401 ở đây sẽ bị đọc thành lỗi phân quyền thay vì hành vi đúng.

    @SecurityRequirements

    @Operation(operationId = "register")
    public UserResponse register(@Valid @RequestBody RegisterRequest req) {
        if (users.existsByEmail(req.email())) {
            throw new ApiExceptions.ConflictException("Email already registered");
        }
        User u = new User();
        u.setEmail(req.email());
        u.setFullName(req.fullName());
        u.setPasswordHash(passwordEncoder.encode(req.password()));
        users.save(u);
        return UserResponse.of(u);
    }

    @PostMapping("/login")
    // `security` rỗng: ba operation này là **công khai có chủ ý**, và đặc tả phải

    // nói ra chuyện đó. Thiếu nó thì chúng thừa hưởng yêu cầu bearer ở mức gốc, và

    // một 401 ở đây sẽ bị đọc thành lỗi phân quyền thay vì hành vi đúng.

    @SecurityRequirements

    @Operation(operationId = "login")
    public TokenResponse login(@Valid @RequestBody LoginRequest req) {
        User u = users.findByEmail(req.email())
                .orElseThrow(() -> new ApiExceptions.UnauthorizedException("Invalid credentials"));

        if (!passwordEncoder.matches(req.password(), u.getPasswordHash())) {
            throw new ApiExceptions.UnauthorizedException("Invalid credentials");
        }

        return issueTokens(u);
    }

    @PostMapping("/refresh")
    // `security` rỗng: ba operation này là **công khai có chủ ý**, và đặc tả phải

    // nói ra chuyện đó. Thiếu nó thì chúng thừa hưởng yêu cầu bearer ở mức gốc, và

    // một 401 ở đây sẽ bị đọc thành lỗi phân quyền thay vì hành vi đúng.

    @SecurityRequirements

    @Operation(operationId = "refresh")
    public TokenResponse refresh(@Valid @RequestBody RefreshRequest req) {
        RefreshToken stored = refreshTokens.findByToken(req.refreshToken())
                .orElseThrow(() -> new ApiExceptions.UnauthorizedException("Invalid refresh token"));

        if (stored.isRevoked() || stored.getExpiresAt().isBefore(Instant.now())) {
            throw new ApiExceptions.UnauthorizedException("Invalid refresh token");
        }

        stored.setRevoked(true);
        refreshTokens.save(stored);

        return issueTokens(stored.getUser());
    }

    private TokenResponse issueTokens(User u) {
        byte[] buf = new byte[32];
        random.nextBytes(buf);
        String refreshValue = Base64.getUrlEncoder().withoutPadding().encodeToString(buf);

        RefreshToken rt = new RefreshToken();
        rt.setToken(refreshValue);
        rt.setUser(u);
        rt.setExpiresAt(Instant.now().plusSeconds(refreshTtlSeconds));
        refreshTokens.save(rt);

        return new TokenResponse(
                jwtService.issueAccessToken(u),
                refreshValue,
                "Bearer",
                jwtService.getAccessTtlSeconds());
    }
}
