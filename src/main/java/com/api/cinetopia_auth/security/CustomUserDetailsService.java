package com.api.cinetopia_auth.security;

import com.api.cinetopia_auth.models.Roles;
import com.api.cinetopia_auth.models.User;
import com.api.cinetopia_auth.repository.UserRepository;
import jakarta.transaction.Transactional;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
public class CustomUserDetailsService implements UserDetailsService {
    private UserRepository userRepository;

    public CustomUserDetailsService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Override
    @Transactional
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        User user = this.userRepository.findUsersWithRolesByEmail(username)
                .orElseThrow(() -> new UsernameNotFoundException("User with this email not found"));

        return org.springframework.security.core.userdetails.User.builder()
                .username(user.getEmail())
                .password(user.getPassword())
                .authorities(user.getRoles().stream()
                        .map(Roles::getRoleName)
                        .map(SimpleGrantedAuthority::new).toList())
                .build();
    }
}
