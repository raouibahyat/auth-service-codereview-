package com.ia.codeReview.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;



public class AuthDtos {

    public record LoginRequest(
            @Email @NotBlank String email,
            @NotBlank String password
    ) {}

    public record RegisterRequest(
            @Email @NotBlank String email,
            @NotBlank @Size(min = 8, message = "Password must be at least 8 characters") String password,
            @NotBlank String name
    ) {}


    public record UserDto(
            String id,
            String email,
            String name,
            String avatarUrl,
            String provider,
            String createdAt
    ) {}

    public record AuthResponse(
            UserDto user,
            String accessToken
    ) {}


    public record RefreshResponse(
            String accessToken
    ) {}
}
