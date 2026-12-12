package com.api.cinetopia_auth.dtos;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotNull;

public record RegisterRequestDTO(@NotNull String name, @NotNull String surname, @NotNull @Email String email, @NotNull String password) {}