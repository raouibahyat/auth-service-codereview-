package com.ia.codeReview.controller;

import com.ia.codeReview.dto.AuthDtos.*;
import com.ia.codeReview.entity.User;
import com.ia.codeReview.service.AuthService;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.Arrays;

@RestController
@RequestMapping("/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;

    @Value("${app.jwt.refresh-token-expiration-ms}")
    private long refreshExpirationMs;

    @Value("${app.cookie.secure}")
    private boolean cookieSecure;


    @PostMapping("/register")
    public ResponseEntity<AuthResponse> register(
            @Valid @RequestBody RegisterRequest req,
            HttpServletResponse response) {

        AuthService.AuthResult result = authService.register(req);
        setRefreshCookie(response, result.rawRefreshToken());
        return ResponseEntity.ok(new AuthResponse(result.user(), result.accessToken()));
    }


    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(
            @Valid @RequestBody LoginRequest req,
            HttpServletResponse response) {

        AuthService.AuthResult result = authService.login(req);
        setRefreshCookie(response, result.rawRefreshToken());
        return ResponseEntity.ok(new AuthResponse(result.user(), result.accessToken()));
    }


    @PostMapping("/refresh")
    public ResponseEntity<RefreshResponse> refresh(
            HttpServletRequest request,
            HttpServletResponse response) {

        String rawToken = extractRefreshCookie(request);
        AuthService.RefreshResult result = authService.refresh(rawToken);
        setRefreshCookie(response, result.rawRefreshToken());
        return ResponseEntity.ok(new RefreshResponse(result.accessToken()));
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(
            HttpServletRequest request,
            HttpServletResponse response) {

        String rawToken = extractRefreshCookie(request);
        authService.logout(rawToken);
        clearRefreshCookie(response);
        return ResponseEntity.noContent().build();
    }


    @GetMapping("/me")
    public ResponseEntity<UserDto> me(@AuthenticationPrincipal User user) {
        return ResponseEntity.ok(authService.me(user));
    }



    private void setRefreshCookie(HttpServletResponse response, String token) {
        Cookie cookie = new Cookie("refresh_token", token);
        cookie.setHttpOnly(true);
        cookie.setSecure(cookieSecure);
        cookie.setPath("/auth/refresh");
        cookie.setMaxAge((int) (refreshExpirationMs / 1000));
        // SameSite=Lax via header (l'API Cookie de Servlet ne le supporte pas nativement)
        response.addCookie(cookie);
        response.addHeader("Set-Cookie",
                String.format("refresh_token=%s; Path=/auth/refresh; HttpOnly; SameSite=Lax%s; Max-Age=%d",
                        token,
                        cookieSecure ? "; Secure" : "",
                        refreshExpirationMs / 1000));
    }

    private void clearRefreshCookie(HttpServletResponse response) {
        response.addHeader("Set-Cookie",
                "refresh_token=; Path=/auth/refresh; HttpOnly; SameSite=Lax; Max-Age=0");
    }

    private String extractRefreshCookie(HttpServletRequest request) {
        if (request.getCookies() == null) {
            throw new com.ia.codeReview.exception.AuthException("No refresh token cookie");
        }
        return Arrays.stream(request.getCookies())
                .filter(c -> "refresh_token".equals(c.getName()))
                .findFirst()
                .map(Cookie::getValue)
                .orElseThrow(() -> new com.ia.codeReview.exception.AuthException("No refresh token cookie"));
    }
}
