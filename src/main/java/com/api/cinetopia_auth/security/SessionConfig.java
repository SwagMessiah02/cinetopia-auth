package com.api.cinetopia_auth.security;

import org.springframework.context.annotation.Configuration;
import org.springframework.session.jdbc.config.annotation.web.http.EnableJdbcHttpSession;

@Configuration
@EnableJdbcHttpSession(
        tableName = "SPRING_SESSION",
        cleanupCron = "0 * * * * *",
        maxInactiveIntervalInSeconds = 86400 // 24 hours
)
public class SessionConfig {}