package com.api.cinetopia_auth.controller;

import com.api.cinetopia_auth.dtos.LoginRequestDTO;
import com.api.cinetopia_auth.dtos.LoginResponseDTO;
import com.api.cinetopia_auth.dtos.RegisterRequestDTO;
import com.api.cinetopia_auth.dtos.RegisterResponseDTO;
import com.api.cinetopia_auth.models.User;
import com.api.cinetopia_auth.repository.RoleRepository;
import com.api.cinetopia_auth.repository.UserRepository;
import com.api.cinetopia_auth.services.JwtTokenService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import jakarta.transaction.Transactional;
import jakarta.validation.Valid;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.annotation.RegisteredOAuth2AuthorizedClient;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.*;
import java.time.Instant;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;

@RestController
@RequestMapping("/auth")
public class
AuthController {
    private final AuthenticationManager authenticationManager;
    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder encoder;
    private final JwtTokenService tokenService;
    private final Logger logger = LoggerFactory.getLogger(AuthController.class);
    private final SecurityContextRepository securityContextRepository = new HttpSessionSecurityContextRepository();

    public AuthController(AuthenticationManager authenticationManager,
                          UserRepository userRepository, RoleRepository roleRepository,
                          PasswordEncoder encoder, JwtTokenService tokenService) {
        this.authenticationManager = authenticationManager;
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.tokenService = tokenService;
        this.encoder = encoder;
    }

    @PostMapping("/login")
    public ResponseEntity<LoginResponseDTO> login(@RequestBody @Valid LoginRequestDTO login, HttpServletRequest request,
                                                  HttpServletResponse response, HttpSession session) {
        try {
            var authentication = new UsernamePasswordAuthenticationToken(login.email(), login.password());
            var auth = this.authenticationManager.authenticate(authentication);
            request.changeSessionId();

            UUID sub = userRepository.findUserByEmail(login.email())
                    .orElseThrow(() -> new UsernameNotFoundException("User with email not found")).getId();

            Jwt jwtToken = (Jwt) session.getAttribute("ACCESS_TOKEN") instanceof Jwt saved ? saved : null;

            boolean isReusable = jwtToken != null
                    && jwtToken.getSubject().equals(sub.toString())
                    && jwtToken.getExpiresAt().isAfter(Instant.now().plusSeconds(60));

            if(!isReusable) {
                jwtToken = this.tokenService
                        .createToken(login.email(), sub.toString(),
                                auth.getAuthorities().stream().map(GrantedAuthority::getAuthority)
                                        .filter(Objects::nonNull)
                                        .filter(role -> !role.equals("FACTOR_PASSWORD"))
                                        .toList());
                session.setAttribute("ACCESS_TOKEN", jwtToken);
            }

            SecurityContext contextHolder = SecurityContextHolder.createEmptyContext();
            contextHolder.setAuthentication(auth);
            SecurityContextHolder.setContext(contextHolder);
            securityContextRepository.saveContext(contextHolder, request, response);

            return ResponseEntity.ok().header("Authorization", "Bearer " + jwtToken.getTokenValue())
                    .body(new LoginResponseDTO("Authenticated: " + auth.isAuthenticated()));
        } catch (AuthenticationException ex) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
        }
    }

    @PostMapping("/register")
    @Transactional
    public ResponseEntity<RegisterResponseDTO> register(@RequestBody @Valid RegisterRequestDTO request) {
        User user = new User();

        user.setName(request.name());
        user.setSurname(request.surname());
        user.setEmail(request.email());
        user.setPassword(encoder.encode(request.password()));
        user.setRoles(Set.of(this.roleRepository.findRolesByRoleName("USER").orElseThrow(RuntimeException::new)));
        this.userRepository.save(user);

        return ResponseEntity.status(HttpStatus.CREATED).body(new RegisterResponseDTO("User created"));
    }

    // Test purpose only
    @GetMapping("/csrf")
    public ResponseEntity<String> csrfToken(CsrfToken token) {
        return ResponseEntity.ok(token.getToken());
    }

    @GetMapping("/postlogout")
    public ResponseEntity<String> logout() {
        return ResponseEntity.ok("Logout");
    }

    @GetMapping("/token")
    public ResponseEntity<Void> token(@RegisteredOAuth2AuthorizedClient("google") OAuth2AuthorizedClient client) {
        HttpHeaders headers = new HttpHeaders();
        headers.set("Authorization", "Bearer " + client.getAccessToken().getTokenValue());
        return ResponseEntity.ok().headers(headers).build();
    }
}