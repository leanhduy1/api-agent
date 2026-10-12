package dev.expensr.security;

import dev.expensr.domain.User;
import dev.expensr.repo.UserRepository;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;
import java.util.Optional;

@Component
public class JwtAuthFilter extends OncePerRequestFilter {

    private final JwtService jwtService;
    private final UserRepository userRepository;

    public JwtAuthFilter(JwtService jwtService, UserRepository userRepository) {
        this.jwtService = jwtService;
        this.userRepository = userRepository;
    }

    /**
     * Cho filter chạy cả trên ERROR dispatch.
     *
     * Nếu không có phần này, một exception mang @ResponseStatus(403) sẽ bị forward sang
     * /error, và vì OncePerRequestFilter không chạy lại nên request mất authentication,
     * kết quả là client nhận 401 thay vì 403.
     */
    @Override
    protected boolean shouldNotFilterErrorDispatch() {
        return false;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain chain) throws ServletException, IOException {

        String header = request.getHeader("Authorization");
        if (header != null && header.startsWith("Bearer ")) {
            String token = header.substring(7);
            try {
                Long userId = jwtService.parseUserId(token);
                Optional<User> user = userRepository.findById(userId);
                if (user.isPresent()) {
                    var authorities = List.of(
                            new SimpleGrantedAuthority("ROLE_" + user.get().getRole().name()));
                    var auth = new UsernamePasswordAuthenticationToken(user.get(), null, authorities);
                    SecurityContextHolder.getContext().setAuthentication(auth);
                }
            } catch (Exception ignored) {
                // Token hỏng hoặc hết hạn. Để request đi tiếp ở trạng thái chưa xác thực,
                // SecurityConfig sẽ trả 401.
                SecurityContextHolder.clearContext();
            }
        }

        chain.doFilter(request, response);
    }
}
