package com.ia.codeReview.service;

import com.ia.codeReview.dto.AuthDtos.*;
import com.ia.codeReview.entity.RefreshToken;
import com.ia.codeReview.entity.User;
import com.ia.codeReview.exception.AuthException;
import com.ia.codeReview.repository.RefreshTokenRepository;
import com.ia.codeReview.repository.UserRepository;
import com.ia.codeReview.security.JwtService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;

@Slf4j
@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final JwtService jwtService;
    private final PasswordEncoder passwordEncoder;

    @Value("${app.jwt.refresh-token-expiration-ms}")
    private long refreshTokenExpirationMs;



    @Transactional
    public AuthResult register(RegisterRequest req) {
        if (userRepository.existsByEmail(req.email())) {
            throw new AuthException("Email already registered");
        }

        User user = User.builder()
                .email(req.email())
                .passwordHash(passwordEncoder.encode(req.password()))
                .name(req.name())
                .provider(User.Provider.EMAIL)
                .build();

        userRepository.save(user);
        log.info("Nouvel utilisateur créé : {}", user.getEmail());
        return buildAuthResult(user);
    }

    @Transactional
    public AuthResult login(LoginRequest req) {
        User user = userRepository.findByEmail(req.email())
                .orElseThrow(() -> new AuthException("Invalid credentials"));

        if (user.getPasswordHash() == null ||
                !passwordEncoder.matches(req.password(), user.getPasswordHash())) {
            throw new AuthException("Invalid credentials");
        }

        return buildAuthResult(user);
    }



    @Transactional
    public RefreshResult refresh(String rawRefreshToken) {
        String hash = sha256(rawRefreshToken);

        RefreshToken stored = refreshTokenRepository.findByTokenHash(hash)
                .orElseThrow(() -> new AuthException("Invalid refresh token"));

        if (!stored.isValid()) {
            refreshTokenRepository.revokeAllByUserId(stored.getUser().getId());
            throw new AuthException("Refresh token reuse detected – all sessions revoked");
        }


        stored.setRevoked(true);
        refreshTokenRepository.save(stored);

        String newRaw = generateSecureToken();
        RefreshToken newToken = RefreshToken.builder()
                .tokenHash(sha256(newRaw))
                .user(stored.getUser())
                .expiresAt(Instant.now().plusMillis(refreshTokenExpirationMs))
                .revoked(false)
                .build();
        refreshTokenRepository.save(newToken);

        String newAccess = jwtService.generateAccessToken(
                stored.getUser().getId(), stored.getUser().getEmail());

        return new RefreshResult(newAccess, newRaw);
    }


    @Transactional
    public void logout(String rawRefreshToken) {
        if (rawRefreshToken == null) return;
        refreshTokenRepository.findByTokenHash(sha256(rawRefreshToken))
                .ifPresent(rt -> {
                    rt.setRevoked(true);
                    refreshTokenRepository.save(rt);
                });
    }



    public UserDto me(User user) {
        return toDto(user);
    }



    private AuthResult buildAuthResult(User user) {
        String accessToken = jwtService.generateAccessToken(user.getId(), user.getEmail());
        String rawRefresh = generateSecureToken();

        RefreshToken rt = RefreshToken.builder()
                .tokenHash(sha256(rawRefresh))
                .user(user)
                .expiresAt(Instant.now().plusMillis(refreshTokenExpirationMs))
                .revoked(false)
                .build();
        refreshTokenRepository.save(rt);

        return new AuthResult(toDto(user), accessToken, rawRefresh);
    }

    private String generateSecureToken() {
        byte[] bytes = new byte[48];
        new SecureRandom().nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String sha256(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 unavailable", e);
        }
    }

    private UserDto toDto(User user) {
        return new UserDto(
                user.getId(),
                user.getEmail(),
                user.getName(),
                user.getAvatarUrl(),
                user.getProvider().name().toLowerCase(),
                user.getCreatedAt() != null ? user.getCreatedAt().toString() : null
        );
    }


    public record AuthResult(UserDto user, String accessToken, String rawRefreshToken) {}
    public record RefreshResult(String accessToken, String rawRefreshToken) {}
}
