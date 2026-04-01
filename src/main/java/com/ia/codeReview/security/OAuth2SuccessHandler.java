package com.ia.codeReview.security;

import com.ia.codeReview.entity.User;
import com.ia.codeReview.repository.UserRepository;
import com.ia.codeReview.service.AuthService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationSuccessHandler;
import org.springframework.stereotype.Component;

import java.io.IOException;

/**
 * Après authentification GitHub réussie :
 * 1. Crée ou récupère l'utilisateur en base
 * 2. Génère access + refresh tokens
 * 3. Redirige vers le frontend avec l'access token en query param
 *    (le refresh est posé en cookie HttpOnly)
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class OAuth2SuccessHandler extends SimpleUrlAuthenticationSuccessHandler {

    private final UserRepository userRepository;
    private final AuthService authService;

    @Value("${app.cors.allowed-origins[0]}")
    private String frontendUrl;

    @Value("${app.jwt.refresh-token-expiration-ms}")
    private long refreshExpirationMs;

    @Value("${app.cookie.secure}")
    private boolean cookieSecure;

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request,
                                        HttpServletResponse response,
                                        Authentication authentication) throws IOException {
        OAuth2User oAuth2User = (OAuth2User) authentication.getPrincipal();

        String email     = oAuth2User.getAttribute("email");
        String name      = oAuth2User.getAttribute("name");
        String avatarUrl = oAuth2User.getAttribute("avatar_url");


        User user = userRepository.findByEmail(email)
                .orElseGet(() -> userRepository.save(
                        User.builder()
                                .email(email)
                                .name(name != null ? name : email)
                                .avatarUrl(avatarUrl)
                                .provider(User.Provider.GITHUB)
                                .build()
                ));


        AuthService.AuthResult result = authService.login(
                new com.ia.codeReview.dto.AuthDtos.LoginRequest(email, ""));
        response.addHeader("Set-Cookie",
                String.format("refresh_token=%s; Path=/auth/refresh; HttpOnly; SameSite=Lax%s; Max-Age=%d",
                        result.rawRefreshToken(),
                        cookieSecure ? "; Secure" : "",
                        refreshExpirationMs / 1000));


        String redirectUrl = frontendUrl + "/auth/callback?token=" + result.accessToken();
        getRedirectStrategy().sendRedirect(request, response, redirectUrl);
    }
}
