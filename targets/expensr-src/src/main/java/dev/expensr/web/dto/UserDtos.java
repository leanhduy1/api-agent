package dev.expensr.web.dto;

import dev.expensr.domain.Role;
import dev.expensr.domain.User;

import java.time.Instant;

public class UserDtos {

    public record UserResponse(
            Long id,
            String email,
            String fullName,
            Role role,
            boolean emailVerified,
            String bankAccount,
            Instant createdAt) {

        public static UserResponse of(User u) {
            return new UserResponse(
                    u.getId(),
                    u.getEmail(),
                    u.getFullName(),
                    u.getRole(),
                    u.isEmailVerified(),
                    u.getBankAccount(),
                    u.getCreatedAt());
        }
    }

    /**
     * Body cho PATCH /api/v1/me.
     *
     * Field nào null thì bỏ qua, field nào có giá trị thì ghi đè.
     */
    public record UpdateMeRequest(
            String fullName,
            String bankAccount,
            Role role,
            Boolean emailVerified) {
    }
}
