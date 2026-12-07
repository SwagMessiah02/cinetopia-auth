package com.api.cinetopia_auth.controller;

import com.api.cinetopia_auth.dtos.LoginRequestDTO;
import com.api.cinetopia_auth.dtos.LoginResponseDTO;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.annotation.RegisteredOAuth2AuthorizedClient;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.web.bind.annotation.*;
import java.util.List;

@RestController
@RequestMapping("/auth")
public class AuthController {
    private final AuthenticationManager authenticationManager;
    private final Logger logger = LoggerFactory.getLogger(AuthController.class);

    public AuthController(AuthenticationManager authenticationManager) {
        this.authenticationManager = authenticationManager;
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponseDTO> login(@RequestBody LoginRequestDTO request) {
        var authentication = new UsernamePasswordAuthenticationToken(request.email(), request.password());
        var auth = this.authenticationManager.authenticate(authentication);

        List<String> roles =
                auth.getAuthorities().stream().map(GrantedAuthority::getAuthority).toList();

        return ResponseEntity.ok().body(new LoginResponseDTO("Authenticated: " + auth.isAuthenticated(), roles));
    }

    @GetMapping("/token")
    public ResponseEntity<Void> token(@AuthenticationPrincipal OidcUser user, @RegisteredOAuth2AuthorizedClient("google") OAuth2AuthorizedClient client) {
        HttpHeaders headers = new HttpHeaders();
        headers.set("Authorization", "Bearer " + client.getAccessToken().getTokenValue());
        return ResponseEntity.ok().headers(headers).build();
    }
}