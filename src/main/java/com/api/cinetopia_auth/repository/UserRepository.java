package com.api.cinetopia_auth.repository;

import com.api.cinetopia_auth.models.User;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import java.util.Optional;
import java.util.UUID;

public interface UserRepository extends JpaRepository<User, UUID> {
    @EntityGraph(attributePaths = "roles")
    @Query("select u from User u where u.email = :email")
    Optional<User> findUsersWithRolesByEmail(String email);

    @Query("select u from User u where u.email = :email")
    Optional<User> findUserByEmail(String email);
}
