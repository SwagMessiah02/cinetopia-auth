package com.api.cinetopia_auth.dtos;

import java.util.List;

public record LoginResponseDTO (String message, List<String> roles) {}