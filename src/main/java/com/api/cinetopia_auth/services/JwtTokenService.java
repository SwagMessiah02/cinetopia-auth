package com.api.cinetopia_auth.services;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.stereotype.Service;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

@Service
public class JwtTokenService {
    @Value("${jwt.public-key}")
    private RSAPublicKey rsaPublicKey;

    @Value("${jwt.private-key}")
    private RSAPrivateKey rsaPrivateKey;

    public String createToken(String username, String sub, List<String> roles) {
        Instant now = Instant.now();
        JwtEncoder jwtEncoder = jwtEncoder();

        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer("cinetopia-auth")
                .audience(List.of("cinetopia-auth"))
                .subject(sub)
                .issuedAt(now)
                .expiresAt(now.plus(60L, ChronoUnit.MINUTES))
                .claim("roles", roles)
                .claim("email", username)
                .build();

        return jwtEncoder.encode(JwtEncoderParameters.from(claims)).getTokenValue();
    }

    private JwtEncoder jwtEncoder() {
        RSAKey key = new RSAKey.Builder(rsaPublicKey).privateKey(rsaPrivateKey).build();
        return new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(key)));
    }
}
